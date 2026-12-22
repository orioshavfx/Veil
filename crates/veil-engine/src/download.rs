//! One HTTPS GET for the kill switch helper's own downloads (GitHub direct updates).
//!
//! The helper runs as root. The socket is pinned to the physical interface (`tun::helper_bypass`),
//! so a TUN never captures it, and the TCP connection goes to an address the helper has already
//! allowed in pf. The body goes to a file under a size limit. A redirect is returned to the
//! caller, which checks the next host before it follows it. Chunked responses are refused.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use veil_proto::Address;
use veil_proto::dial;
use veil_proto::tls::TlsClient;

/// What one request came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hop {
    /// A redirect. The target is the `Location` header as the server sent it.
    Redirect(String),
    /// The body was written to the file. The number of bytes.
    Body(u64),
}

/// The response head may not exceed this.
const HEAD_LIMIT: usize = 16 * 1024;
/// A read that waits longer than this fails.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Requests `path` from `host` at `ip` (TLS, port 443) and writes a 200 body to `dst`, of at most
/// `max` bytes. `dst` is created only for a 200 response. Any other status is an error, except
/// a redirect, which is returned as [`Hop::Redirect`].
pub async fn get_to_file(host: &str, ip: IpAddr, path: &str, dst: &Path, max: u64) -> io::Result<Hop> {
    let bypass = tokio::task::spawn_blocking(crate::tun::helper_bypass).await.map_err(io::Error::other)??;
    let tcp = dial::tcp_connect_with(&Address::Socket(SocketAddr::new(ip, 443)), Some(&bypass)).await?;
    let tls = TlsClient::new(host, &["http/1.1".to_string()], false)?;
    let mut conn = tls.connect(tcp).await?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: veil-helper\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await?;

    let mut buf: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(end) = find_head_end(&buf) {
            break end;
        }
        if buf.len() > HEAD_LIMIT {
            return Err(io::Error::other("the response head is too large"));
        }
        let mut chunk = [0u8; 4096];
        let n = read_some(&mut conn, &mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the connection closed before the response"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let mut body = buf.split_off(head_end);
    let head = parse_head(&buf)?;

    if let Some(location) = head.location.clone().filter(|_| matches!(head.status, 301 | 302 | 303 | 307 | 308)) {
        return Ok(Hop::Redirect(location));
    }
    if head.status != 200 {
        return Err(io::Error::other(format!("HTTP {}", head.status)));
    }
    if head.chunked {
        return Err(io::Error::other("chunked responses are not supported"));
    }
    if let Some(n) = head.content_length
        && n > max
    {
        return Err(io::Error::other(format!("the download is {n} bytes, over the {max} byte limit")));
    }

    let mut out = tokio::fs::File::create(dst).await?;
    let mut written: u64 = 0;
    loop {
        if !body.is_empty() {
            written += body.len() as u64;
            if written > max {
                return Err(io::Error::other(format!("the download is over the {max} byte limit")));
            }
            out.write_all(&body).await?;
        }
        let mut chunk = vec![0u8; 64 * 1024];
        let n = read_some(&mut conn, &mut chunk).await?;
        if n == 0 {
            break;
        }
        chunk.truncate(n);
        body = chunk;
    }
    out.flush().await?;
    out.sync_all().await?;
    if let Some(n) = head.content_length
        && written != n
    {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the download ended early"));
    }
    Ok(Hop::Body(written))
}

async fn read_some<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    timeout(IO_TIMEOUT, r.read(buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no data for a minute"))?
}

/// The fields of a response head the download needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

/// Index just past the blank line that ends a response head.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_head(head: &[u8]) -> io::Result<Head> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other("bad status line"))?;
    let mut out = Head { status, location: None, content_length: None, chunked: false };
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => out.location = Some(value.to_string()),
            "content-length" => {
                out.content_length = Some(value.parse().map_err(|_| io::Error::other("bad content-length"))?);
            }
            "transfer-encoding" => out.chunked |= value.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_end_is_after_the_blank_line() {
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody"), Some(25));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[test]
    fn parses_status_length_and_location() {
        let h = parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nContent-Type: x\r\n\r\n").unwrap();
        assert_eq!(h, Head { status: 200, location: None, content_length: Some(42), chunked: false });
        let r = parse_head(b"HTTP/1.1 302 Found\r\nlocation: https://objects.githubusercontent.com/a?x=1\r\n\r\n").unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(r.location.as_deref(), Some("https://objects.githubusercontent.com/a?x=1"));
    }

    #[test]
    fn chunked_and_bad_heads_are_recognised() {
        let c = parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert!(c.chunked);
        assert!(parse_head(b"garbage\r\n\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: many\r\n\r\n").is_err());
    }
}
