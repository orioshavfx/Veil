//! Outbound SOCKS5 client (RFC 1928 + RFC 1929 username/password auth).

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Address, BoxStream};

/// Performs the SOCKS5 handshake and TCP CONNECT request on an already-connected stream.
pub async fn connect(
    mut stream: BoxStream,
    username: Option<&str>,
    password: Option<&str>,
    dst: &Address,
) -> io::Result<BoxStream> {
    let has_auth = username.is_some() || password.is_some();
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("socks5: unexpected server version {}", choice[0]),
        ));
    }

    match choice[1] {
        0x00 => {}
        0x02 => {
            let u = username.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socks5: username or password exceeds 255 bytes",
                ));
            }
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            stream.write_all(&auth).await?;
            stream.flush().await?;

            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("socks5: authentication failed (status {})", resp[1]),
                ));
            }
        }
        0xff => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socks5: server rejected offered authentication methods",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("socks5: unsupported auth method {other}"),
            ));
        }
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    dst.write_socks(&mut req);
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut rep = [0u8; 4];
    stream.read_exact(&mut rep).await?;
    if rep[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("socks5: invalid reply version {}", rep[0]),
        ));
    }
    if rep[1] != 0x00 {
        let msg = match rep[1] {
            1 => "general SOCKS server failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        return Err(io::Error::other(format!("socks5 connect {dst}: {msg} ({})", rep[1])));
    }

    match rep[3] {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        3 => {
            let len = stream.read_u8().await? as usize;
            let mut rest = vec![0u8; len + 2];
            stream.read_exact(&mut rest).await?;
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("socks5: unknown reply address type {atyp}"),
            ));
        }
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_with_userpass_auth() {
        let (client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 4];
            server.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 2, 0, 2]);
            server.write_all(&[5, 2]).await.unwrap();

            let mut auth_head = [0u8; 2];
            server.read_exact(&mut auth_head).await.unwrap();
            assert_eq!(auth_head[0], 1);
            let mut u = vec![0u8; auth_head[1] as usize];
            server.read_exact(&mut u).await.unwrap();
            let plen = server.read_u8().await.unwrap() as usize;
            let mut p = vec![0u8; plen];
            server.read_exact(&mut p).await.unwrap();
            assert_eq!((&u[..], &p[..]), (&b"user"[..], &b"pass"[..]));
            server.write_all(&[1, 0]).await.unwrap();

            let mut req = [0u8; 4];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..3], &[5, 1, 0]);
            assert_eq!(req[3], 3);
            let dlen = server.read_u8().await.unwrap() as usize;
            let mut dom = vec![0u8; dlen];
            server.read_exact(&mut dom).await.unwrap();
            let port = server.read_u16().await.unwrap();
            assert_eq!((&dom[..], port), (&b"example.com"[..], 443));
            server.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();

            let mut msg = [0u8; 4];
            server.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            server.write_all(b"pong").await.unwrap();
        });

        let dst = Address::from_host("example.com", 443);
        let mut s = connect(Box::new(client), Some("user"), Some("pass"), &dst).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        srv.await.unwrap();
    }
}
