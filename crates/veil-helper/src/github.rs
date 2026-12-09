//! Checks for the helper's own GitHub downloads ("allow GitHub updates directly").
//!
//! Only these three hosts, over https, on the default port, and only with a file name of plain
//! characters. The download itself is in `veil_engine::download`; the helper calls these checks
//! before it connects and again for every redirect.

/// The only hosts the helper will download from. Exact names, no wildcards.
pub const HOSTS: [&str; 3] = ["github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"];

/// Largest download accepted (400 MiB).
pub const MAX_BYTES: u64 = 400 * 1024 * 1024;

/// How many redirects one download may follow (github.com to the asset hosts is usually one).
pub const MAX_REDIRECTS: usize = 5;

/// A checked URL: the host (one of [`HOSTS`]) and the path with its query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub path: String,
}

/// Accepts `https://<allowed host><path>` and nothing else. Userinfo, an explicit port, spaces,
/// control characters and backslashes are refused, so the host cannot be disguised.
pub fn parse_url(url: &str) -> Result<Target, String> {
    let rest = url.strip_prefix("https://").ok_or_else(|| "only https:// addresses are allowed".to_string())?;
    if rest.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'\\') {
        return Err("the address contains spaces or control characters".into());
    }
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if !HOSTS.contains(&host) {
        return Err(format!("{host} is not one of the GitHub hosts Veil may download from"));
    }
    Ok(Target { host: host.to_string(), path: path.to_string() })
}

/// A file name for the update directory: `[A-Za-z0-9._-]{1,128}`, and never a hidden file or a
/// directory entry (`.`, `..`), so it cannot leave the directory it is written to.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Refuses a download whose declared size is over the limit.
pub fn check_size(bytes: u64) -> Result<(), String> {
    if bytes > MAX_BYTES {
        return Err(format!("the download is {bytes} bytes, over the {MAX_BYTES} byte limit"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_hosts_over_https_are_accepted() {
        let t = parse_url("https://github.com/owner/repo/releases/download/v1/Veil.tar.gz").unwrap();
        assert_eq!(t.host, "github.com");
        assert_eq!(t.path, "/owner/repo/releases/download/v1/Veil.tar.gz");
        let t = parse_url("https://objects.githubusercontent.com/a/b?X-Amz-Signature=abc").unwrap();
        assert_eq!(t.host, "objects.githubusercontent.com");
        assert_eq!(t.path, "/a/b?X-Amz-Signature=abc");
        let t = parse_url("https://release-assets.githubusercontent.com").unwrap();
        assert_eq!(t.path, "/");
    }

    #[test]
    fn other_hosts_and_schemes_are_refused() {
        for url in [
            "http://github.com/x",
            "ftp://github.com/x",
            "https://example.com/x",
            "https://raw.githubusercontent.com/x",
            "https://github.com.evil.example/x",
            "https://evil.example/github.com/x",
            "https://user@github.com/x",
            "https://github.com:8443/x",
            "https://GitHub.com/x",
            "https:///x",
            "github.com/x",
        ] {
            assert!(parse_url(url).is_err(), "{url} must be refused");
        }
    }

    #[test]
    fn spaces_control_characters_and_backslashes_are_refused() {
        for url in ["https://github.com/a b", "https://github.com/a\nb", "https://github.com/a\\..\\b", "https://github.com/\u{7f}"] {
            assert!(parse_url(url).is_err(), "{url:?}");
        }
    }

    #[test]
    fn names_are_plain_and_bounded() {
        assert!(valid_name("Veil-2.0.0-alpha.1.dmg"));
        assert!(valid_name("latest_x86-64.json"));
        assert!(valid_name(&"a".repeat(128)));
        for bad in ["", ".", "..", ".hidden", "a/b", "a b", "../etc", "a\nb", "é.dmg", "x;rm", &"a".repeat(129)] {
            assert!(!valid_name(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn size_limit_is_400_mib() {
        assert!(check_size(0).is_ok());
        assert!(check_size(MAX_BYTES).is_ok());
        assert!(check_size(MAX_BYTES + 1).is_err());
        assert_eq!(MAX_BYTES, 419_430_400);
    }
}
