use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A single server the user can connect to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    /// Subscription this profile came from, `None` for manually added ones.
    #[serde(default)]
    pub subscription_id: Option<Uuid>,
    pub server: ServerConfig,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    /// Shown at the top of the list; survives subscription refreshes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pinned: bool,
}

impl Profile {
    pub fn new(name: impl Into<String>, server: ServerConfig) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            subscription_id: None,
            server,
            latency_ms: None,
            pinned: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerConfig {
    pub address: String,
    pub port: u16,
    pub protocol: Protocol,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub security: Security,
}

impl ServerConfig {
    /// The same server, dialled at `ip` instead of `address`.
    ///
    /// Used under the kill switch, where the helper has already resolved the name over the
    /// physical interface (the engine must not resolve it again while pf blocks DNS). Everything
    /// that defaulted to the host name keeps the host name: TLS SNI, the WebSocket `Host` header
    /// and the Hysteria 2 server name. For an IP literal `address` this changes nothing.
    pub fn pinned(&self, ip: IpAddr) -> ServerConfig {
        let host = self.address.clone();
        let is_hysteria = matches!(self.protocol, Protocol::Hysteria2 { .. });
        // Same defaults as the outbound code: WebSocket Host first (not for Hysteria), else the address.
        let ws_host = match &self.transport {
            Transport::Ws { host: Some(h), .. } if !is_hysteria => h.clone(),
            _ => host.clone(),
        };
        let mut s = self.clone();
        s.address = ip.to_string();
        s.security = match self.security.clone() {
            Security::Tls(mut t) => {
                t.sni.get_or_insert(ws_host);
                Security::Tls(t)
            }
            // Hysteria 2 always runs TLS over QUIC and names the server by its address when no
            // TLS settings are given; the same name, written out explicitly.
            _ if is_hysteria => Security::Tls(TlsConfig { sni: Some(host.clone()), ..TlsConfig::default() }),
            other => other,
        };
        if let Transport::Ws { host: h @ None, .. } = &mut s.transport {
            *h = Some(host);
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Protocol {
    Vless {
        uuid: Uuid,
        #[serde(default)]
        flow: Option<String>,
    },
    Vmess {
        uuid: Uuid,
        #[serde(default)]
        alter_id: u16,
        #[serde(default = "default_vmess_cipher")]
        cipher: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    /// Hysteria 2 over QUIC; TLS settings come from `security`.
    Hysteria2 {
        auth: String,
        /// Salamander obfuscation password, if the server uses it.
        #[serde(default)]
        obfs_password: Option<String>,
    },
    /// Outbound SOCKS5 proxy (TCP CONNECT, optional username/password auth).
    Socks5 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
}

fn default_vmess_cipher() -> String {
    "auto".into()
}

impl Protocol {
    pub fn name(&self) -> &'static str {
        match self {
            Protocol::Vless { .. } => "vless",
            Protocol::Vmess { .. } => "vmess",
            Protocol::Trojan { .. } => "trojan",
            Protocol::Shadowsocks { .. } => "shadowsocks",
            Protocol::Hysteria2 { .. } => "hysteria2",
            Protocol::Socks5 { .. } => "socks5",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    Ws {
        #[serde(default)]
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    Grpc {
        service_name: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Security {
    #[default]
    None,
    Tls(TlsConfig),
    Reality(RealityConfig),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    /// Hysteria 2 `pinSHA256`: lowercase hex SHA-256 digests (64 chars) of the server's leaf
    /// certificate (DER). When non-empty the certificate is accepted only if it matches one
    /// of them, and chain/name verification is replaced by this check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin_sha256: Vec<String>,
}

/// Parses one certificate pin: 64 hex digits, case-insensitive, optionally separated by `:` or `-`.
pub fn parse_pin_sha256(s: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = s.trim().bytes().filter(|b| !matches!(b, b':' | b'-')).collect();
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in digits.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Formats a pin the way `to_link` writes it: lowercase hex.
pub fn format_pin_sha256(pin: &[u8; 32]) -> String {
    pin.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub sni: String,
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub spider_x: Option<String>,
}

/// A remote list of profiles that is refreshed periodically.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscription {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    /// Refresh interval in hours.
    #[serde(default = "default_update_interval")]
    pub update_interval_hours: u32,
    #[serde(default)]
    pub last_updated: Option<u64>,
    #[serde(default)]
    pub usage: Option<SubscriptionUsage>,
}

fn default_update_interval() -> u32 {
    12
}

/// Parsed `subscription-userinfo` header.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionUsage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    /// Unix timestamp, 0 when the subscription never expires.
    pub expire: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trojan(address: &str, security: Security, transport: Transport) -> ServerConfig {
        ServerConfig {
            address: address.into(),
            port: 443,
            protocol: Protocol::Trojan { password: "p".into() },
            transport,
            security,
        }
    }

    #[test]
    fn pinned_dials_the_ip_and_keeps_the_name_for_tls_and_ws() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let tls = Security::Tls(TlsConfig::default());
        let p = trojan("vpn.example.com", tls, Transport::Ws { path: "/w".into(), host: None }).pinned(ip);
        assert_eq!(p.address, "203.0.113.7");
        assert_eq!(p.port, 443);
        let Security::Tls(t) = &p.security else { panic!("tls kept") };
        assert_eq!(t.sni.as_deref(), Some("vpn.example.com"));
        assert_eq!(p.transport, Transport::Ws { path: "/w".into(), host: Some("vpn.example.com".into()) });
    }

    #[test]
    fn pinned_keeps_explicit_sni_and_ws_host() {
        let ip: IpAddr = "2001:db8::7".parse().unwrap();
        let tls = Security::Tls(TlsConfig { sni: Some("front.example".into()), ..TlsConfig::default() });
        let ws = Transport::Ws { path: "/".into(), host: Some("cdn.example".into()) };
        let p = trojan("vpn.example.com", tls, ws.clone()).pinned(ip);
        assert_eq!(p.address, "2001:db8::7");
        let Security::Tls(t) = &p.security else { panic!("tls kept") };
        assert_eq!(t.sni.as_deref(), Some("front.example"));
        assert_eq!(p.transport, ws);
    }

    #[test]
    fn pinned_leaves_plain_and_reality_servers_without_tls_alone() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let p = trojan("vpn.example.com", Security::None, Transport::Tcp).pinned(ip);
        assert_eq!(p.security, Security::None);
        assert_eq!(p.transport, Transport::Tcp);
    }

    #[test]
    fn pinned_hysteria_names_the_host_as_before() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let hy = ServerConfig {
            address: "hy.example.com".into(),
            port: 443,
            protocol: Protocol::Hysteria2 { auth: "a".into(), obfs_password: None },
            transport: Transport::Tcp,
            security: Security::None,
        };
        let p = hy.pinned(ip);
        assert_eq!(p.address, "203.0.113.7");
        // Before: sni = address ("hy.example.com"), no pins, not insecure.
        assert_eq!(
            p.security,
            Security::Tls(TlsConfig { sni: Some("hy.example.com".into()), ..TlsConfig::default() })
        );
    }

    #[test]
    fn pinning_an_ip_literal_changes_nothing_observable() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let s = trojan("203.0.113.7", Security::Tls(TlsConfig::default()), Transport::Tcp);
        let p = s.pinned(ip);
        assert_eq!(p.address, s.address);
        let Security::Tls(t) = &p.security else { panic!("tls kept") };
        assert_eq!(t.sni.as_deref(), Some("203.0.113.7"));
    }
}
