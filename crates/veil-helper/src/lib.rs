//! Privileged helper for TUN mode: protocol, client and installer.
//!
//! The helper runs as root under launchd or systemd, or as a Windows service, and accepts JSON-line requests
//! on a Unix socket or a named pipe, only from the user it was installed for.

use std::path::{Path, PathBuf};

pub mod daemon;
pub mod github;
pub mod killswitch;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use veil_config::{RoutingConfig, ServerConfig};
pub use veil_engine::tun::TunRoutes;

pub const LABEL: &str = "dev.veil.helper";
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "+", env!("VEIL_BUILD_ID"));

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Start {
        server: Box<ServerConfig>,
        routing: RoutingConfig,
        geo_dir: PathBuf,
        /// Local SOCKS/HTTP port that also runs alongside TUN.
        mixed_port: u16,
        #[serde(default)]
        routes: TunRoutes,
        /// Bring the tunnel up already on standby (the kill switch before the first connect).
        #[serde(default)]
        standby: bool,
        /// Kill switch on: the system's packet filter (pf, nftables, WFP) blocks everything except the VPN
        /// server and the TUN device, and
        /// the block survives the session dying. Lifted only by [`Request::Stop`].
        #[serde(default)]
        killswitch: bool,
    },
    /// Switch server and/or rules of the running session without restarting TUN.
    Update {
        server: Option<Box<ServerConfig>>,
        routing: Option<RoutingConfig>,
        geo_dir: PathBuf,
    },
    /// Stop the tunnel and lift the kill switch (Off). The only request that flushes the rules,
    /// with a Start without the kill switch.
    Stop,
    /// Stop the engine and TUN, and keep the kill switch rules as Held (Session to Held).
    /// Never lifts the rules. Used by quit with "keep block on quit", and by the update restart.
    Release,
    /// Arms (`armed: true`) or disarms "block after reboot". Arming resolves `server` over the
    /// physical interface and writes `killswitch.json` (IPs only); `bundle` is the app bundle the
    /// app runs from. Disarming deletes the file. Stop does not disarm.
    Persist {
        armed: bool,
        #[serde(default)]
        server: Option<Box<ServerConfig>>,
        #[serde(default)]
        bundle: Option<String>,
    },
    /// Allows (`on`) or refuses root TCP/443 to the three GitHub hosts while the block is Held.
    /// Off by default.
    GithubDirect { on: bool },
    /// Downloads a release asset as root from one of the three GitHub hosts (https only), into
    /// `/Library/Application Support/dev.veil.helper/update/<name>`. Needs [`Request::GithubDirect`]
    /// on. The helper does not verify the file; the app verifies its signature.
    FetchGithub { url: String, name: String },
    Status,
    /// Kill switch: `on` keeps TUN, routes and DNS but refuses every connection that would go
    /// through the VPN (and closes those open through it); `off` lets them through again.
    Standby { on: bool },
    /// Re-resolves the server (its name, unpinned) and moves the running session to the new
    /// addresses, without restarting TUN or lifting the kill switch. Only while a session runs.
    Reconnect { server: Box<ServerConfig> },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    /// SHA-256 of the running helper executable; the app compares it with the
    /// helper it ships to decide whether to reinstall.
    #[serde(default)]
    pub binary_hash: String,
    pub running: bool,
    pub upload: u64,
    pub download: u64,
    /// The running session is on standby (see [`Request::Standby`]).
    #[serde(default)]
    pub standby: bool,
    /// The block pf holds: `"off"`, `"session"`, `"held"` or `"boot"`. None from a helper that
    /// predates the field.
    #[serde(default)]
    pub block: Option<String>,
    /// "Block after reboot" is armed (killswitch.json exists and was accepted).
    #[serde(default)]
    pub persist_armed: bool,
    /// GitHub direct downloads are on (see [`Request::GithubDirect`]).
    #[serde(default)]
    pub github_direct: bool,
    /// The running tunnel is stalled: the VPN has not answered for [`STALL_AFTER`]-long while
    /// connections were attempted (see `veil_engine::Health`).
    #[serde(default)]
    pub stalled: bool,
    /// Milliseconds since the VPN last answered; None before its first answer.
    #[serde(default)]
    pub server_silent_ms: Option<u64>,
    /// Connections opened since the VPN last answered.
    #[serde(default)]
    pub unanswered: u32,
    /// Failed connection attempts to the VPN since it last answered.
    #[serde(default)]
    pub proxy_failures: u32,
    /// The addresses the engine dials, as `ip:port`. Empty without the kill switch.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Where `endpoints` came from: `"fresh"`, `"cached"` or `"saved"`. None without endpoints.
    #[serde(default)]
    pub endpoints_source: Option<String>,
    /// Why the addresses are not fresh: the resolver's error, set while the source is `"cached"`.
    #[serde(default)]
    pub resolve_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Status(Status),
    /// A file downloaded by [`Request::FetchGithub`]: its path and size.
    Fetched { path: String, bytes: u64 },
    /// The session now dials `endpoints` (`ip:port`). `cached` when the name could not be
    /// resolved and the last address for the same host and port was used; `resolve_error` says why.
    Reconnected { endpoints: Vec<String>, cached: bool, resolve_error: Option<String> },
    Error { message: String },
}

/// Prefix of the daemon's answer to a request it cannot parse (see `daemon_unix` and `daemon_windows`).
pub const BAD_REQUEST: &str = "bad request:";

/// The helper's `Error` message as the app shows it. The app reinstalls a helper that is not
/// the one it ships before starting TUN, so a mismatch should not happen; if a helper from
/// another Veil build is still asked something it does not know, say what to do instead of
/// showing serde's "unknown variant" alone.
pub fn error_text(message: &str) -> String {
    if message.starts_with(BAD_REQUEST) {
        format!(
            "The installed TUN helper belongs to a different version of Veil and did not understand the request. \
             Disconnect and connect again to reinstall it (the system asks for administrator permission). ({message})"
        )
    } else {
        message.to_string()
    }
}

pub fn status() -> Result<Status> {
    match call(&Request::Status)? {
        Response::Status(s) => Ok(s),
        other => bail!("unexpected response {other:?}"),
    }
}

pub fn file_hash(path: &Path) -> Result<String> {
    use sha2::Digest;
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

/// True when the running helper is exactly the binary at `shipped`.
pub fn is_current(shipped: &Path) -> bool {
    let Ok(want) = file_hash(shipped) else { return false };
    status().is_ok_and(|s| s.binary_hash == want)
}

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{INSTALL_PATH, PLIST_PATH, SOCKET_PATH, call, install, uninstall};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{INSTALL_PATH, SOCKET_PATH, UNIT_PATH, call, install, install_deb, uninstall};

/// Plans for the Windows helper that need no Windows API (names, SDDL, binPath, step order). Compiled
/// on Windows and in tests, so the plans are checked on every platform.
#[cfg(any(windows, test))]
pub mod windows_plan;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    UnsafeFolder, call, install, install_elevated, rescue_elevated, uninstall, uninstall_elevated, upgrade_elevated,
};
/// Win32 wrappers for the Windows helper (security, service control, files, the registry).
#[cfg(windows)]
pub mod windows_native;
/// The Windows service: SCM entry point, named-pipe server and request handler.
#[cfg(windows)]
pub mod daemon_windows;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standby_request_json() {
        let on = serde_json::to_string(&Request::Standby { on: true }).unwrap();
        assert_eq!(on, r#"{"cmd":"standby","on":true}"#);
        assert!(matches!(serde_json::from_str(&on).unwrap(), Request::Standby { on: true }));
        assert!(matches!(
            serde_json::from_str(r#"{"cmd":"standby","on":false}"#).unwrap(),
            Request::Standby { on: false }
        ));
        // What older clients send still reads the same.
        assert!(matches!(serde_json::from_str(r#"{"cmd":"stop"}"#).unwrap(), Request::Stop));
        assert!(matches!(serde_json::from_str(r#"{"cmd":"status"}"#).unwrap(), Request::Status));
        // `on` is required: a bare standby request must not silently mean "off".
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"standby"}"#).is_err());
    }

    #[test]
    fn unknown_requests_get_an_explained_error() {
        // What an older helper does with a request it does not know: it
        // answers with an error, and the app turns that into advice.
        let e = serde_json::from_str::<Request>(r#"{"cmd":"something_newer","x":1}"#).unwrap_err();
        let answer = format!("{BAD_REQUEST} {e}");
        let shown = error_text(&answer);
        assert!(shown.contains("different version of Veil"), "{shown}");
        assert!(shown.contains("connect again"));
        assert!(shown.contains("something_newer"));
        // Other errors pass through unchanged.
        assert_eq!(error_text("not running"), "not running");
        // A `Status` from an older helper without `binary_hash` never matches the shipped
        // binary, so the app reinstalls it before starting TUN.
        let old: Status = serde_json::from_str(r#"{"version":"0.9.0+1","running":false,"upload":0,"download":0}"#).unwrap();
        assert!(old.binary_hash.is_empty());
    }

    #[test]
    fn phase_two_requests_have_their_names() {
        assert_eq!(serde_json::to_string(&Request::Release).unwrap(), r#"{"cmd":"release"}"#);
        assert!(matches!(serde_json::from_str(r#"{"cmd":"stop"}"#).unwrap(), Request::Stop));
        assert!(matches!(serde_json::from_str(r#"{"cmd":"release"}"#).unwrap(), Request::Release));
        let gh = serde_json::from_str::<Request>(r#"{"cmd":"github_direct","on":true}"#).unwrap();
        assert!(matches!(gh, Request::GithubDirect { on: true }));
        let fetch = serde_json::from_str::<Request>(
            r#"{"cmd":"fetch_github","url":"https://github.com/a/b","name":"x.dmg"}"#,
        )
        .unwrap();
        assert!(matches!(fetch, Request::FetchGithub { ref name, .. } if name == "x.dmg"));
        // Persist without a server or bundle is a disarm request, which needs armed alone.
        let off = serde_json::from_str::<Request>(r#"{"cmd":"persist","armed":false}"#).unwrap();
        assert!(matches!(off, Request::Persist { armed: false, server: None, bundle: None }));
        let on = serde_json::from_str::<Request>(r#"{"cmd":"persist","armed":true}"#).unwrap();
        assert!(matches!(on, Request::Persist { armed: true, .. }));
    }

    #[test]
    fn fetched_response_names_path_and_bytes() {
        let r = Response::Fetched { path: "/Library/x/update/a.dmg".into(), bytes: 7 };
        let text = serde_json::to_string(&r).unwrap();
        assert_eq!(text, r#"{"result":"fetched","path":"/Library/x/update/a.dmg","bytes":7}"#);
        assert!(matches!(serde_json::from_str(&text).unwrap(), Response::Fetched { bytes: 7, .. }));
    }

    #[test]
    fn status_phase_two_fields_default_for_old_helpers() {
        let old = r#"{"version":"1.0.0+x","binary_hash":"ab","running":false,"upload":0,"download":0}"#;
        let s: Status = serde_json::from_str(old).unwrap();
        assert_eq!(s.block, None);
        assert!(!s.persist_armed && !s.github_direct);
        let new = Status { block: Some("held".into()), persist_armed: true, github_direct: true, ..Default::default() };
        let back: Status = serde_json::from_str(&serde_json::to_string(&new).unwrap()).unwrap();
        assert_eq!(back.block.as_deref(), Some("held"));
        assert!(back.persist_armed && back.github_direct);
    }

    #[test]
    fn status_from_an_older_helper_reads_without_stall_fields() {
        // A Status from a helper that predates the liveness fields: they take their defaults.
        let old = r#"{"version":"2.0.0+x","binary_hash":"ab","running":true,"upload":1,"download":2,"standby":false,"block":"session","persist_armed":true,"github_direct":false}"#;
        let s: Status = serde_json::from_str(old).unwrap();
        assert!(s.running && !s.stalled);
        assert_eq!(s.server_silent_ms, None);
        assert_eq!((s.unanswered, s.proxy_failures), (0, 0));
        assert!(s.endpoints.is_empty() && s.endpoints_source.is_none() && s.resolve_error.is_none());
    }

    #[test]
    fn status_liveness_fields_round_trip() {
        let new = Status {
            running: true,
            stalled: true,
            server_silent_ms: Some(46_000),
            unanswered: 4,
            proxy_failures: 3,
            endpoints: vec!["203.0.113.7:443".into(), "[2001:db8::7]:443".into()],
            endpoints_source: Some("cached".into()),
            resolve_error: Some("resolve vpn.example: timeout".into()),
            ..Default::default()
        };
        let text = serde_json::to_string(&Response::Status(new)).unwrap();
        let Response::Status(back) = serde_json::from_str(&text).unwrap() else { panic!("status expected") };
        assert!(back.stalled);
        assert_eq!(back.server_silent_ms, Some(46_000));
        assert_eq!((back.unanswered, back.proxy_failures), (4, 3));
        assert_eq!(back.endpoints, ["203.0.113.7:443", "[2001:db8::7]:443"]);
        assert_eq!(back.endpoints_source.as_deref(), Some("cached"));
        assert_eq!(back.resolve_error.as_deref(), Some("resolve vpn.example: timeout"));
    }

    #[test]
    fn reconnect_request_and_reply_json() {
        let server = ServerConfig {
            address: "vpn.example".into(),
            port: 443,
            protocol: veil_config::Protocol::Hysteria2 { auth: "a".into(), obfs_password: None },
            transport: veil_config::Transport::Tcp,
            security: veil_config::Security::None,
        };
        let req = serde_json::to_string(&Request::Reconnect { server: Box::new(server) }).unwrap();
        assert!(req.starts_with(r#"{"cmd":"reconnect","server":{"#), "{req}");
        assert!(matches!(serde_json::from_str(&req).unwrap(), Request::Reconnect { ref server } if server.address == "vpn.example"));
        // A reply that says the name was not resolved and the cached address was used.
        let reply = Response::Reconnected {
            endpoints: vec!["203.0.113.7:443".into()],
            cached: true,
            resolve_error: Some("resolve vpn.example: timeout".into()),
        };
        let text = serde_json::to_string(&reply).unwrap();
        assert!(text.starts_with(r#"{"result":"reconnected""#), "{text}");
        let Response::Reconnected { endpoints, cached, resolve_error } = serde_json::from_str(&text).unwrap() else {
            panic!("reconnected expected")
        };
        assert_eq!(endpoints, ["203.0.113.7:443"]);
        assert!(cached);
        assert!(resolve_error.is_some());
    }

    #[test]
    fn status_without_standby_reads_as_off() {
        // A status from an older helper.
        let old = r#"{"version":"0.1.0+x","binary_hash":"ab","running":true,"upload":1,"download":2}"#;
        let s: Status = serde_json::from_str(old).unwrap();
        assert!(s.running && !s.standby);
        assert_eq!((s.upload, s.download), (1, 2));
        let new = Status { running: true, standby: true, ..Default::default() };
        let back: Status = serde_json::from_str(&serde_json::to_string(&new).unwrap()).unwrap();
        assert!(back.standby);
        // The new field goes over the wire with the response.
        let resp = serde_json::to_string(&Response::Status(new)).unwrap();
        assert!(resp.contains(r#""standby":true"#));
        assert!(matches!(serde_json::from_str(&resp).unwrap(), Response::Status(Status { standby: true, .. })));
    }
}
