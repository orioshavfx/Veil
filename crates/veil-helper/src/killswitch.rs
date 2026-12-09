//! Kill switch on macOS, enforced by the packet filter (pf) and not only by the engine.
//!
//! The block is rendered by [`render`] (pure) in one of three phases, or it is Off (no rules):
//! - **Session**: the engine runs. The TUN device passes, and so does the helper's own root
//!   traffic (`user 0`): direct connections, direct DNS and the connection to the server.
//! - **Held**: no engine. Root DNS passes so names resolve, and, when the GitHub setting is on,
//!   root TCP/443 to the three GitHub hosts. Nothing else leaves.
//! - **Boot**: the server addresses only, no DNS. The first load of a Start (before the TUN
//!   device exists), and the block restored at boot from `killswitch.json`.
//!
//! Every phase also passes loopback, AirDrop (awdl0), DHCP and the local network (see [`render`]).
//! IPv4 and IPv6 multicast (224.0.0.0/4, ff00::/8) are exempt too, so mDNS and printer discovery work.
//!
//! Transitions (driven by daemon_unix.rs; the decisions are in this file):
//! - **Start**: Boot (server addresses) → Session, two loads. The first load never leaves a gap.
//! - **Release**, the watcher (client exit, engine death) and a failed TUN: Session → Held. Never Off.
//! - **Stop**, the explicit request only: → Off, the anchor is flushed and the pf reference released.
//!   Also a Start without the kill switch (the app sends it only when the setting is off).
//! - **Boot**: [`boot_plan`] decides from the kernel anchor and `killswitch.json`.
//! - **Repair**: the watchdog re-applies the same rules when pf was disabled, the main ruleset no
//!   longer names the anchor, or the anchor differs from what was loaded.
//!
//! A dead app, a dead engine, a dead helper or a reboot never lift the rules. Only Stop does.
//! Open states are killed only where [`state_action`] says the new rules no longer allow them.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// The pf anchor Veil owns. Nothing else is written to it.
pub const ANCHOR: &str = "dev.veil";

/// Directory on the system volume where the helper keeps its generated files (root only).
#[cfg(target_os = "macos")]
pub const STATE_DIR: &str = "/Library/Application Support/dev.veil.helper";
#[cfg(not(target_os = "macos"))]
pub const STATE_DIR: &str = "/var/lib/veil-helper";

/// The cache of server addresses for "block after reboot", inside [`STATE_DIR`].
const PERSIST_FILE: &str = "killswitch.json";

/// The three modes that together let the app read a GitHub download and keep everything else private:
/// - [`STATE_DIR_MODE`] 0711, root owned: other users may traverse the directory by name (so
///   `update/` is reachable) but cannot list it. Nothing in it is readable through this mode.
/// - [`UPDATE_DIR_MODE`] 0755, root owned: holds only the file of the current GitHub download.
/// - [`PERSIST_FILE_MODE`] 0600, root owned: killswitch.json. The DNS backup is 0600 too.
/// - [`UPDATE_FILE_MODE`] 0644: the downloaded file inside `update/`, readable by the app.
///
/// The geo staging directory inside the state directory stays 0700.
pub const STATE_DIR_MODE: u32 = 0o711;
pub const UPDATE_DIR_MODE: u32 = 0o755;
pub const UPDATE_FILE_MODE: u32 = 0o644;
pub const PERSIST_FILE_MODE: u32 = 0o600;

/// Local networks that stay reachable in every phase: RFC 1918, link-local IPv4.
const LAN_V4: &str = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16";
/// IPv6 link-local unicast.
const LAN_V6: &str = "fe80::/10";
/// IPv6 multicast (neighbour discovery, mDNS and the like).
const MULTICAST_V6: &str = "ff00::/8";
/// IPv4 multicast (mDNS, SSDP, printer discovery).
const MULTICAST_V4: &str = "224.0.0.0/4";

/// True for a name pf can take in a rule: `utunN` only, so nothing from the outside
/// can be spliced into the ruleset.
pub fn valid_tun_name(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Which rules are in force. The phase decides what the engine may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Server addresses, LAN and loopback only. No DNS for the helper.
    Boot,
    /// No engine: root DNS and, if enabled, the GitHub hosts.
    Held,
    /// The engine runs on this TUN device.
    Session { tun: String },
}

impl Phase {
    /// The name the helper reports in `Status.block`.
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Boot => "boot",
            Phase::Held => "held",
            Phase::Session { .. } => "session",
        }
    }
}

/// What the rules let through, one item each. Comparing two sets tells what a change removes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Allow {
    /// A VPN server, by address and port.
    Endpoint(IpAddr, u16),
    /// The TUN device, by name (Session only).
    Tun(String),
    /// The physical gateway, for unicast DHCP renewals.
    Gateway(Ipv4Addr),
    /// Every root connection (Session only): the engine's direct traffic and direct DNS.
    RootAll,
    /// Root DNS on port 53 (Held only), so the helper can resolve names without a tunnel.
    RootDns,
    /// A GitHub address for root TCP/443 (Held only, and only with the GitHub setting on).
    Github(IpAddr),
}

/// The rules of one block, and the anchor as pf reported it after they were loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engaged {
    pub phase: Phase,
    pub servers: Vec<(IpAddr, u16)>,
    /// The physical gateway, kept for the DHCP rule while a TUN holds the default route.
    pub gateway: Option<Ipv4Addr>,
    /// GitHub addresses for root TCP/443. Empty unless the phase is Held.
    pub github: Vec<IpAddr>,
    /// The anchor as pf reported it right after the rules were loaded. The watchdog compares
    /// the live anchor with this text. Empty until the rules are loaded.
    pub loaded: String,
}

impl Engaged {
    /// A block with these rules. `github` is kept only for the Held phase.
    pub fn new(phase: Phase, servers: Vec<(IpAddr, u16)>, gateway: Option<Ipv4Addr>, github: Vec<IpAddr>) -> Self {
        let github = if phase == Phase::Held { github } else { Vec::new() };
        Self { phase, servers, gateway, github, loaded: String::new() }
    }

    /// The items these rules let through.
    pub fn allowed(&self) -> BTreeSet<Allow> {
        let mut set: BTreeSet<Allow> = self.servers.iter().map(|(ip, port)| Allow::Endpoint(*ip, *port)).collect();
        if let Some(gw) = self.gateway {
            set.insert(Allow::Gateway(gw));
        }
        match &self.phase {
            Phase::Boot => {}
            Phase::Session { tun } => {
                set.insert(Allow::Tun(tun.clone()));
                set.insert(Allow::RootAll);
            }
            Phase::Held => {
                set.insert(Allow::RootDns);
                set.extend(self.github.iter().map(|ip| Allow::Github(*ip)));
            }
        }
        set
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn rules(&self) -> String {
        render(self)
    }
}

/// The anchor's rules for one block. pf takes the first rule that matches, and every pass rule
/// here is `quick`, so the order is the policy: loopback, AirDrop, DHCP, the local network, the
/// servers, the phase's own rules, and the catch-all block last.
///
/// Malformed input cannot add a rule: a TUN name that is not `utunN` gets no TUN rules at all.
pub fn render(e: &Engaged) -> String {
    let mut r = String::from("# Veil kill switch (generated). The first matching rule decides; the last rule blocks.\n");
    // Every phase.
    r.push_str("pass quick on lo0 all\n");
    r.push_str("pass quick on awdl0 all keep state\n");
    // DHCP client traffic only: lease requests to broadcast, renewals to the gateway when known.
    r.push_str("pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 keep state\n");
    if let Some(gw) = e.gateway {
        r.push_str(&format!("pass out quick inet proto udp from any port 68 to {gw} port 67 keep state\n"));
    }
    r.push_str("pass in quick inet proto udp from any port 67 to any port 68 keep state\n");
    // The local network, both ways. Inbound IPv6 multicast is addressed to the group, not to us.
    r.push_str(&format!("pass out quick inet to {{ {LAN_V4} }} keep state\n"));
    r.push_str(&format!("pass in quick inet from {{ {LAN_V4} }} keep state\n"));
    r.push_str(&format!("pass out quick inet6 to {{ {LAN_V6} {MULTICAST_V6} }} keep state\n"));
    r.push_str(&format!("pass in quick inet6 from {{ {LAN_V6} }} keep state\n"));
    r.push_str(&format!("pass in quick inet6 to {{ {MULTICAST_V6} }} keep state\n"));
    r.push_str(&format!("pass out quick inet to {{ {MULTICAST_V4} }} keep state\n"));
    r.push_str(&format!("pass in quick inet to {{ {MULTICAST_V4} }} keep state\n"));
    for (ip, port) in &e.servers {
        let family = if ip.is_ipv4() { "inet" } else { "inet6" };
        r.push_str(&format!("pass out quick {family} proto {{ tcp udp }} to {ip} port {port} keep state\n"));
    }
    match &e.phase {
        Phase::Boot => {}
        Phase::Session { tun } => {
            if valid_tun_name(tun) {
                r.push_str(&format!("pass out quick on {tun} all keep state\n"));
                r.push_str(&format!("pass in quick on {tun} all keep state\n"));
            }
            r.push_str("pass out quick proto { tcp udp } all user 0 keep state\n");
        }
        Phase::Held => {
            r.push_str("pass out quick proto { tcp udp } to any port 53 user 0 keep state\n");
            for ip in &e.github {
                let family = if ip.is_ipv4() { "inet" } else { "inet6" };
                r.push_str(&format!("pass out quick {family} proto tcp to {ip} port 443 user 0 keep state\n"));
            }
        }
    }
    r.push_str("block drop quick all\n");
    r
}

/// The reference that makes pf evaluate our anchor before Apple's, in the main ruleset.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn anchor_reference() -> String {
    format!("anchor \"{ANCHOR}\" quick")
}

/// The main ruleset: `base` (the system's /etc/pf.conf) with our anchor reference inserted
/// before the first filter `anchor` line, so Veil's rules are evaluated before Apple's anchors.
/// Translation rules (`nat-anchor`, `rdr-anchor`) stay before it, as pfctl requires. The
/// reference is added once; if `base` already names the anchor, it is returned unchanged.
pub fn render_main(base: &str) -> String {
    let named = format!("anchor \"{ANCHOR}\"");
    if base.lines().any(|l| l.trim_start().starts_with(&named)) {
        let mut out = base.to_string();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }
    let reference = anchor_reference();
    let mut out = String::with_capacity(base.len() + reference.len() + 2);
    let mut inserted = false;
    for line in base.lines() {
        if !inserted && line.split_whitespace().next() == Some("anchor") {
            out.push_str(&reference);
            out.push('\n');
            inserted = true;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !inserted {
        out.push_str(&reference);
        out.push('\n');
    }
    out
}

/// True when the main ruleset (`pfctl -sr`) names our anchor.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn main_references_anchor(ruleset: &str) -> bool {
    let named = format!("anchor \"{ANCHOR}\"");
    ruleset.lines().any(|l| l.trim_start().starts_with(&named))
}

/// Filters the addresses a resolver returned down to the ones the kill switch may let through.
/// Fake addresses (198.18.0.0/15, handed out by the TUN resolver), loopback, unspecified,
/// multicast and broadcast addresses are refused. IPv4 comes first and duplicates are dropped.
/// An empty result is an error, so a block never gets an empty server list by accident.
pub fn usable_endpoints(ips: &[IpAddr], port: u16) -> Result<Vec<(IpAddr, u16)>, String> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for ip in ips {
        if is_usable(*ip) && !out.iter().any(|(o, _)| o == ip) {
            out.push((*ip, port));
        }
    }
    out.sort_by_key(|(ip, _)| ip.is_ipv6());
    if out.is_empty() {
        return Err(format!("no usable address among {} returned", ips.len()));
    }
    Ok(out)
}

/// False for the addresses that [`usable_endpoints`] refuses.
pub fn is_usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let fake = o[0] == 198 && (o[1] & 0xFE) == 18; // 198.18.0.0/15
            !(fake || v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()),
    }
}

/// What a change of rules does to connections that are already open. pf keeps a state for each
/// connection it passed, and a state keeps passing without being checked against the rules. So a
/// connection the new rules no longer allow must be killed explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateAction {
    /// Kill every state. Used when the block goes from nothing to something, when the TUN device
    /// goes away, and when root's direct access or root DNS is withdrawn (Session to Held, Held to Boot).
    FlushAll,
    /// Kill the states to and from these hosts only. Used when a server, gateway or GitHub address
    /// is no longer allowed; the tunnel's other connections are left alone.
    KillHosts(Vec<IpAddr>),
    /// Nothing that was allowed is removed: flush nothing.
    Keep,
}

/// Decides [`StateAction`] for a change from `old` rules (None when no block was engaged by this
/// helper) to `new` rules. The rule is "flush only when the rules become stricter": adding an item
/// keeps everything open. Removing one kills what it allowed.
pub fn state_action(old: Option<&BTreeSet<Allow>>, new: &BTreeSet<Allow>) -> StateAction {
    let Some(old) = old else { return StateAction::FlushAll };
    let removed: Vec<&Allow> = old.difference(new).collect();
    if removed.is_empty() {
        return StateAction::Keep;
    }
    if removed.iter().any(|a| matches!(a, Allow::Tun(_) | Allow::RootAll | Allow::RootDns)) {
        return StateAction::FlushAll;
    }
    let still_allowed: BTreeSet<IpAddr> = new.iter().filter_map(host_of).collect();
    let mut hosts: Vec<IpAddr> =
        removed.iter().copied().filter_map(host_of).filter(|ip| !still_allowed.contains(ip)).collect();
    hosts.sort();
    hosts.dedup();
    StateAction::KillHosts(hosts)
}

fn host_of(a: &Allow) -> Option<IpAddr> {
    match a {
        Allow::Endpoint(ip, _) | Allow::Github(ip) => Some(*ip),
        Allow::Gateway(gw) => Some(IpAddr::V4(*gw)),
        Allow::Tun(_) | Allow::RootAll | Allow::RootDns => None,
    }
}

/// The server addresses saved for "block after reboot": the cache the helper keeps in
/// `killswitch.json`. IPs only, no host names, no credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistFile {
    pub ips: Vec<IpAddr>,
    pub port: u16,
    /// The app bundle the app runs from. At boot the block is skipped when it is gone.
    pub bundle: String,
}

impl PersistFile {
    /// The file for these endpoints. None when there are none, or they do not share one port.
    pub fn from_endpoints(endpoints: &[(IpAddr, u16)], bundle: String) -> Option<Self> {
        let port = endpoints.first()?.1;
        if endpoints.iter().any(|(_, p)| *p != port) {
            return None;
        }
        Some(Self { ips: endpoints.iter().map(|(ip, _)| *ip).collect(), port, bundle })
    }

    pub fn endpoints(&self) -> Vec<(IpAddr, u16)> {
        self.ips.iter().map(|ip| (*ip, self.port)).collect()
    }

    /// Checks what [`parse_persist`] must refuse: no usable address, port 0, a bundle path that is not absolute.
    fn is_valid(&self) -> bool {
        !self.ips.is_empty()
            && self.ips.iter().all(|ip| is_usable(*ip))
            && self.port != 0
            && Path::new(&self.bundle).is_absolute()
    }
}

/// What the cache file says. `Corrupt` covers unreadable, wrong owner or mode, unknown JSON and
/// invalid values alike: the boot block then fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Persisted {
    Absent,
    Armed(PersistFile),
    Corrupt,
}

/// Reads the text of `killswitch.json`. Anything that does not parse to a valid file is corrupt.
pub fn parse_persist(text: &str) -> Persisted {
    match serde_json::from_str::<PersistFile>(text) {
        Ok(f) if f.is_valid() => Persisted::Armed(f),
        _ => Persisted::Corrupt,
    }
}

/// What the helper does at start, from the kernel anchor and the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootPlan {
    /// Nothing armed and no rules in the kernel: nothing to restore.
    Nothing,
    /// The kernel still holds rules (the helper restarted, the Mac did not): keep them, as Held.
    Adopt(Vec<(IpAddr, u16)>),
    /// Armed: block from the cached servers only (phase Boot). Empty when the cache is corrupt.
    Boot(Vec<(IpAddr, u16)>),
    /// Armed, but the app bundle is gone: remove the cache and block nothing.
    Forget,
}

/// The table for start-up. `kernel` is the anchor text pf holds now (empty after a reboot),
/// `file` what `killswitch.json` says, and `bundle_exists` whether the app it names is still there.
pub fn boot_plan(kernel: &str, file: &Persisted, bundle_exists: bool) -> BootPlan {
    if !kernel.trim().is_empty() {
        let servers = match file {
            Persisted::Armed(f) => f.endpoints(),
            _ => servers_in_anchor(kernel),
        };
        return BootPlan::Adopt(servers);
    }
    match file {
        Persisted::Absent => BootPlan::Nothing,
        Persisted::Corrupt => BootPlan::Boot(Vec::new()),
        Persisted::Armed(f) if bundle_exists => BootPlan::Boot(f.endpoints()),
        Persisted::Armed(_) => BootPlan::Forget,
    }
}

/// The server endpoints that an anchor's text lets through (`pass ... proto { tcp udp } to IP port N`).
/// Used only when the cache is not usable and the kernel still holds the rules.
pub fn servers_in_anchor(text: &str) -> Vec<(IpAddr, u16)> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for line in text.lines() {
        // pf may print the braces as written or split them into one rule per protocol.
        let is_server_line = line.contains("proto { tcp udp }") || line.contains("proto tcp") || line.contains("proto udp");
        // DHCP rules constrain the source port; the server rules do not.
        if !is_server_line || line.contains(" user ") || line.contains("from any port") {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let Some(i) = toks.iter().position(|t| *t == "to") else { continue };
        let Some(ip) = toks.get(i + 1).and_then(|t| t.parse::<IpAddr>().ok()) else { continue };
        let mut j = i + 2;
        if toks.get(j) != Some(&"port") {
            continue;
        }
        j += 1;
        if toks.get(j) == Some(&"=") {
            j += 1;
        }
        let Some(port) = toks.get(j).and_then(|t| t.parse::<u16>().ok()) else { continue };
        if port == 67 || port == 68 || !is_usable(ip) || out.iter().any(|(o, p)| *o == ip && *p == port) {
            continue;
        }
        out.push((ip, port));
    }
    out
}

/// Interface the kernel uses to reach an address: after TUN starts, `utunN` for the internet.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn tun_interface(route_output: &str) -> Option<String> {
    route_output
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface:"))
        .map(|s| s.trim().to_string())
        .filter(|s| valid_tun_name(s))
}

/// The gateway of the physical network, from `route -n get default` output. None while the
/// default route goes through a `utun` device: its gateway says nothing about the physical network.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn physical_gateway(route_output: &str) -> Option<Ipv4Addr> {
    let iface = route_output.lines().find_map(|l| l.trim().strip_prefix("interface:")).map(str::trim)?;
    if iface.starts_with("utun") {
        return None;
    }
    route_output.lines().find_map(|l| l.trim().strip_prefix("gateway:")).and_then(|g| g.trim().parse().ok())
}

/// The reference token that `pfctl -E` prints on stderr (`Token : <number>`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_token(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|l| {
            let (key, value) = l.trim().split_once(':')?;
            (key.trim() == "Token").then(|| value.trim().to_string())
        })
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

/// True when `pfctl -s info` reports the packet filter as enabled.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn info_enabled(info: &str) -> bool {
    info.lines().any(|l| l.trim_start().starts_with("Status: Enabled"))
}

#[cfg(target_os = "macos")]
fn pfctl(args: &[&str]) -> anyhow::Result<String> {
    use anyhow::bail;
    let out = std::process::Command::new("/sbin/pfctl").args(args).output()?;
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        bail!("pfctl {}: {stderr}", args.join(" "));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Enables pf and returns the reference token the helper holds afterwards. `pfctl -E` is called
/// only when no token is held: each call adds a reference, and each reference must be released
/// with `pfctl -X` (see [`release`]). Returns `None` when pf reports no token.
#[cfg(target_os = "macos")]
fn enable(token: Option<String>) -> anyhow::Result<Option<String>> {
    use anyhow::bail;
    if token.is_some() {
        return Ok(token);
    }
    let out = std::process::Command::new("/sbin/pfctl").arg("-E").output()?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() && !text.contains("already enabled") {
        bail!("pfctl -E: {}", text.trim());
    }
    Ok(parse_token(&text))
}

/// Releases a pf reference taken with [`enable`]. pf turns itself off again when no reference is
/// left, so the user's packet filter state is restored. Called only after the anchor is flushed.
#[cfg(target_os = "macos")]
pub fn release(token: String) {
    if let Err(e) = pfctl(&["-X", &token]) {
        tracing::warn!("cannot release pf token {token}: {e:#}");
    }
}

#[cfg(not(target_os = "macos"))]
pub fn release(_token: String) {}

/// Creates the state directory and sets [`STATE_DIR_MODE`] (see the comment on that constant).
#[cfg(unix)]
fn prepare_state_dir() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(STATE_DIR).context("create kill switch state dir")?;
    std::fs::set_permissions(STATE_DIR, std::fs::Permissions::from_mode(STATE_DIR_MODE))?;
    Ok(())
}

/// Makes sure the main ruleset names the anchor, loading it only when it does not (a reload
/// replaces the whole main ruleset). The main ruleset is /etc/pf.conf plus the reference.
#[cfg(target_os = "macos")]
fn ensure_main() -> anyhow::Result<()> {
    use anyhow::Context;
    if main_references_anchor(&pfctl(&["-sr"])?) {
        return Ok(());
    }
    let base = std::fs::read_to_string("/etc/pf.conf").context("read /etc/pf.conf")?;
    let main_path = format!("{STATE_DIR}/main.pf");
    write_root_file(&main_path, &render_main(&base))?;
    pfctl(&["-f", &main_path])?;
    Ok(())
}

/// Loads `rules` as the anchor (one atomic replace) and returns what pf now reports for it.
#[cfg(target_os = "macos")]
fn load_anchor(rules: &str) -> anyhow::Result<String> {
    let anchor_path = format!("{STATE_DIR}/anchor.pf");
    write_root_file(&anchor_path, rules)?;
    pfctl(&["-a", ANCHOR, "-f", &anchor_path])?;
    pfctl(&["-a", ANCHOR, "-sr"])
}

/// Applies `action` to open states. Killing single hosts is best effort (a host with no states
/// is not an error for pfctl, and a failure only leaves that host's old states in place, which
/// the rules no longer check); flushing everything must succeed.
#[cfg(target_os = "macos")]
fn flush_states(action: &StateAction) -> anyhow::Result<()> {
    match action {
        StateAction::FlushAll => pfctl(&["-F", "states"]).map(|_| ()),
        StateAction::KillHosts(hosts) => {
            for ip in hosts {
                if let Err(e) = pfctl(&["-k", &ip.to_string()]) {
                    tracing::warn!("cannot kill states to {ip}: {e:#}");
                }
            }
            Ok(())
        }
        StateAction::Keep => Ok(()),
    }
}

/// Result of [`apply`]. `token` is the pf reference the helper holds afterwards. `rules` is set
/// once the anchor holds the new rules, even if a later step failed; `error` says what failed.
pub struct Applied {
    pub token: Option<String>,
    pub rules: Option<Engaged>,
    pub error: Option<anyhow::Error>,
}

/// Puts `next` in place. Steps, in order: enable pf (once, token kept), make sure the main
/// ruleset names the anchor, load the anchor in one step, apply `action` to open states. The
/// previous rules stay in force until the load succeeds.
#[cfg(target_os = "macos")]
pub fn apply(token: Option<String>, mut next: Engaged, action: &StateAction) -> Applied {
    let keep = token.clone();
    let token = match prepare_state_dir().and_then(|()| enable(token)) {
        Ok(t) => t,
        Err(e) => return Applied { token: keep, rules: None, error: Some(e) },
    };
    match ensure_main().and_then(|()| load_anchor(&next.rules())) {
        Err(e) => Applied { token, rules: None, error: Some(e) },
        Ok(loaded) => {
            next.loaded = loaded;
            let error = flush_states(action).err();
            Applied { token, rules: Some(next), error }
        }
    }
}

#[cfg(not(target_os = "macos"))]
pub fn apply(token: Option<String>, _next: Engaged, _action: &StateAction) -> Applied {
    Applied { token, rules: None, error: Some(anyhow::anyhow!("the packet filter is only available on macOS")) }
}

/// The anchor as pf holds it now, empty when there is none (or pf cannot say).
#[cfg(target_os = "macos")]
pub fn kernel_anchor() -> String {
    pfctl(&["-a", ANCHOR, "-sr"]).unwrap_or_default()
}

#[cfg(not(target_os = "macos"))]
pub fn kernel_anchor() -> String {
    String::new()
}

/// What is wrong with the rules in pf, if anything, read without changing anything. Empty when
/// all is well: pf is enabled, the main ruleset names the anchor, and the anchor is what was loaded.
#[cfg(target_os = "macos")]
pub fn problems(block: &Engaged) -> anyhow::Result<Vec<&'static str>> {
    // Checked first and alone: with pf off the other reads may fail, and the repair must still run.
    if !info_enabled(&pfctl(&["-s", "info"])?) {
        return Ok(vec!["pf disabled"]);
    }
    let mut found = Vec::new();
    if !main_references_anchor(&pfctl(&["-sr"])?) {
        found.push("main ruleset no longer names the anchor");
    }
    if pfctl(&["-a", ANCHOR, "-sr"])? != block.loaded {
        found.push("anchor rules changed");
    }
    Ok(found)
}

#[cfg(not(target_os = "macos"))]
pub fn problems(_block: &Engaged) -> anyhow::Result<Vec<&'static str>> {
    Ok(Vec::new())
}

/// Remove Veil's rules by flushing the anchor. Used only on an explicit Stop, or a Start without
/// the kill switch, never when the session dies. The caller releases the pf reference.
#[cfg(target_os = "macos")]
pub fn flush() -> anyhow::Result<()> {
    pfctl(&["-a", ANCHOR, "-F", "all"]).map(|_| ())
}

/// The interface the kernel would use for the internet, once TUN has taken the default route.
#[cfg(target_os = "macos")]
pub fn current_tun() -> Option<String> {
    let out = std::process::Command::new("/sbin/route").args(["-n", "get", "1.1.1.1"]).output().ok()?;
    tun_interface(&String::from_utf8_lossy(&out.stdout))
}

/// Interface pf passes for the TUN device. Off macOS there is no packet filter, so there is no TUN to put in rules.
#[cfg(not(target_os = "macos"))]
pub fn current_tun() -> Option<String> {
    None
}

/// The physical gateway the kernel would use now, or None while a TUN holds the default route.
#[cfg(target_os = "macos")]
pub fn current_gateway() -> Option<Ipv4Addr> {
    let out = std::process::Command::new("/sbin/route").args(["-n", "get", "default"]).output().ok()?;
    physical_gateway(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(target_os = "macos"))]
pub fn current_gateway() -> Option<Ipv4Addr> {
    None
}

/// Lift the rules from the daemon's async code. Off macOS there is nothing to lift.
pub async fn flush_or_noop() -> anyhow::Result<()> {
    tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "macos")]
        {
            flush()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(())
        }
    })
    .await?
}

/// Path of the cache file (root only).
pub fn persist_path() -> String {
    format!("{STATE_DIR}/{PERSIST_FILE}")
}

/// Reads the cache file as root would trust it: a regular file owned by root with mode 0600.
/// Anything else that exists is corrupt, not absent.
#[cfg(unix)]
pub fn read_persist() -> Persisted {
    use std::os::unix::fs::MetadataExt;
    let path = persist_path();
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Persisted::Absent,
        Err(_) => return Persisted::Corrupt,
    };
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 {
        return Persisted::Corrupt;
    }
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_persist(&text),
        Err(_) => Persisted::Corrupt,
    }
}

/// Writes the cache file: mode 0600 inside the 0700 state directory, replaced atomically.
#[cfg(unix)]
pub fn write_persist(file: &PersistFile) -> anyhow::Result<()> {
    let json = serde_json::to_string(file)?;
    prepare_state_dir()?;
    write_root_file(&persist_path(), &json)
}

/// Removes the cache file (disarms "block after reboot"). A missing file is not an error.
pub fn remove_persist() -> anyhow::Result<()> {
    match std::fs::remove_file(persist_path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context("remove killswitch.json"),
    }
}

/// Rewrites the cache with new endpoints, keeping its bundle, when the setting is armed.
/// Returns whether it was armed.
#[cfg(unix)]
pub fn refresh_persist(endpoints: &[(IpAddr, u16)]) -> anyhow::Result<bool> {
    let Persisted::Armed(old) = read_persist() else { return Ok(false) };
    let file = PersistFile::from_endpoints(endpoints, old.bundle).context("no endpoints to remember")?;
    write_persist(&file)?;
    Ok(true)
}

#[cfg(unix)]
fn write_root_file(path: &str, content: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, content).with_context(|| format!("write {tmp}"))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(PERSIST_FILE_MODE))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replace {path}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The rule lines of a rendered anchor, without the comment.
    fn rule_lines(r: &str) -> Vec<&str> {
        r.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).collect()
    }

    fn engaged(phase: Phase, servers: Vec<(IpAddr, u16)>) -> Engaged {
        Engaged::new(phase, servers, None, Vec::new())
    }

    fn set(items: &[Allow]) -> BTreeSet<Allow> {
        items.iter().cloned().collect()
    }

    #[test]
    fn session_passes_tun_and_root_and_blocks_the_rest() {
        let r = render(&engaged(Phase::Session { tun: "utun4".into() }, vec![(ip("203.0.113.7"), 443)]));
        assert!(r.contains("pass out quick inet proto { tcp udp } to 203.0.113.7 port 443 keep state"));
        assert!(r.contains("pass out quick on utun4 all keep state"));
        assert!(r.contains("pass in quick on utun4 all keep state"));
        assert!(r.contains("pass out quick proto { tcp udp } all user 0 keep state"));
        assert!(!r.contains("port 53 user 0"), "root DNS is a Held rule only");
        assert!(r.contains("pass quick on lo0 all"));
        // The catch-all block comes last, so every pass rule above it wins.
        assert!(r.find("block drop quick all").unwrap() > r.find("pass out quick on utun4").unwrap());
        assert_eq!(r.matches("block drop").count(), 1);
    }

    #[test]
    fn held_allows_only_root_dns_and_github_hosts() {
        let gh = vec![ip("140.82.112.3"), ip("2606:50c0::1")];
        let e = Engaged::new(Phase::Held, vec![(ip("203.0.113.7"), 443)], None, gh);
        let r = render(&e);
        assert!(r.contains("pass out quick proto { tcp udp } to any port 53 user 0 keep state"));
        assert!(r.contains("pass out quick inet proto tcp to 140.82.112.3 port 443 user 0 keep state"));
        assert!(r.contains("pass out quick inet6 proto tcp to 2606:50c0::1 port 443 user 0 keep state"));
        assert!(!r.contains("utun"), "no tunnel in Held");
        assert!(!r.lines().any(|l| l.contains("proto { tcp udp } all user 0")), "no general root pass in Held");
    }

    #[test]
    fn held_without_github_setting_has_no_table_rules() {
        let r = render(&engaged(Phase::Held, vec![(ip("203.0.113.7"), 443)]));
        assert!(!r.contains("port 443 user 0"));
        assert!(r.contains("port 53 user 0"));
    }

    #[test]
    fn github_addresses_are_kept_only_for_held() {
        let gh = vec![ip("140.82.112.3")];
        let session = Engaged::new(Phase::Session { tun: "utun4".into() }, vec![], None, gh.clone());
        assert!(session.github.is_empty());
        assert!(!render(&session).contains("port 443 user 0"));
        assert!(!session.allowed().iter().any(|a| matches!(a, Allow::Github(_))));
    }

    #[test]
    fn boot_has_servers_and_lan_only() {
        let r = render(&engaged(Phase::Boot, vec![(ip("203.0.113.7"), 443)]));
        assert!(r.contains("pass out quick inet proto { tcp udp } to 203.0.113.7 port 443 keep state"));
        assert!(!r.contains("port 53"), "no root DNS at boot");
        assert!(!r.contains("user 0"));
        assert!(!r.contains("utun"));
        assert!(r.ends_with("block drop quick all\n"));
    }

    #[test]
    fn every_phase_has_the_common_part_and_the_block_last() {
        let gw = Some(Ipv4Addr::new(192, 168, 1, 1));
        let phases = [
            Engaged::new(Phase::Boot, vec![(ip("2001:db8::1"), 1080)], gw, vec![]),
            Engaged::new(Phase::Held, vec![(ip("2001:db8::1"), 1080)], gw, vec![ip("140.82.112.3")]),
            Engaged::new(Phase::Session { tun: "utun4".into() }, vec![(ip("2001:db8::1"), 1080)], gw, vec![]),
        ];
        for e in &phases {
            let r = render(e);
            let rules = rule_lines(&r);
            assert_eq!(*rules.last().unwrap(), "block drop quick all", "{r}");
            assert!(rules.iter().all(|l| l.contains(" quick ")), "{rules:?}");
            assert_eq!(rules.iter().filter(|l| l.starts_with("block")).count(), 1);
            assert!(r.contains("pass quick on lo0 all"));
            assert!(r.contains("pass quick on awdl0 all keep state"));
            assert!(r.contains("to { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 } keep state"));
            assert!(r.contains("pass out quick inet6 to { fe80::/10 ff00::/8 } keep state"));
            assert!(r.contains("pass in quick inet6 to { ff00::/8 } keep state"));
            assert!(r.contains("pass out quick inet to { 224.0.0.0/4 } keep state"), "{r}");
            assert!(r.contains("pass in quick inet to { 224.0.0.0/4 } keep state"), "{r}");
            assert!(r.contains("pass out quick inet proto udp from any port 68 to 192.168.1.1 port 67 keep state"));
            assert!(r.contains("pass out quick inet6 proto { tcp udp } to 2001:db8::1 port 1080 keep state"));
        }
    }

    #[test]
    fn rules_do_not_pass_root_outside_session() {
        for e in [
            engaged(Phase::Boot, vec![]),
            Engaged::new(Phase::Held, vec![], None, vec![ip("140.82.112.3")]),
        ] {
            assert!(!render(&e).contains("all user 0"), "{:?}", e.phase);
        }
    }

    #[test]
    fn malformed_tun_name_gets_no_tun_rules() {
        let r = render(&engaged(Phase::Session { tun: "utun0 all\npass".into() }, vec![]));
        assert!(!r.contains("utun"), "{r}");
        assert!(r.ends_with("block drop quick all\n"));
    }

    #[test]
    fn server_list_renders_only_the_listed_addresses_in_each_phase() {
        for phase in [Phase::Boot, Phase::Held, Phase::Session { tun: "utun9".into() }] {
            let r = render(&engaged(phase, vec![(ip("203.0.113.7"), 443)]));
            assert_eq!(r.matches("to 203.0.113.7 port 443").count(), 1, "{r}");
        }
    }

    #[test]
    fn main_ruleset_names_the_anchor_before_apple_anchors() {
        let base = "scrub-anchor \"com.apple/*\" all\n\
                    nat-anchor \"com.apple/*\" all\n\
                    rdr-anchor \"com.apple/*\" all\n\
                    anchor \"com.apple/*\" all\n\
                    load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n";
        let main = render_main(base);
        // Line starts only: "scrub-anchor" and "nat-anchor" contain "anchor" too.
        let ours = main.find("\nanchor \"dev.veil\" quick").unwrap();
        let apple = main.find("\nanchor \"com.apple/*\" all").unwrap();
        let nat = main.find("\nnat-anchor").unwrap();
        assert!(nat < ours && ours < apple, "{main}");
        assert_eq!(main.matches("anchor \"dev.veil\"").count(), 1);
    }

    #[test]
    fn main_ruleset_is_not_extended_twice() {
        let once = render_main("scrub all\n");
        assert!(once.ends_with("anchor \"dev.veil\" quick\n"));
        assert_eq!(render_main(&once), once);
    }

    #[test]
    fn server_filter_refuses_fake_loopback_unspecified_and_multicast() {
        let refused = ["198.18.0.2", "198.19.255.254", "127.0.0.1", "0.0.0.0", "224.0.0.251", "255.255.255.255", "::1", "::", "ff02::1"];
        for r in refused {
            assert!(!is_usable(ip(r)), "{r} must be refused");
        }
        // Just outside the fake range, and ordinary servers.
        assert!(is_usable(ip("198.20.0.1")));
        assert!(is_usable(ip("198.17.255.255")));
        assert!(is_usable(ip("203.0.113.7")));
        assert!(is_usable(ip("2001:db8::7")));
    }

    #[test]
    fn server_list_is_filtered_deduplicated_and_ipv4_first() {
        let got = usable_endpoints(&[ip("2001:db8::7"), ip("198.18.0.2"), ip("203.0.113.7"), ip("203.0.113.7")], 443)
            .unwrap();
        assert_eq!(got, vec![(ip("203.0.113.7"), 443), (ip("2001:db8::7"), 443)]);
    }

    #[test]
    fn server_list_never_empty() {
        assert!(usable_endpoints(&[], 443).is_err());
        assert!(usable_endpoints(&[ip("198.18.0.2"), ip("127.0.0.1")], 443).is_err());
    }

    #[test]
    fn states_are_flushed_only_when_rules_get_stricter() {
        let server = Allow::Endpoint(ip("203.0.113.7"), 443);
        let gw = Allow::Gateway(Ipv4Addr::new(192, 168, 1, 1));
        let tun = Allow::Tun("utun4".into());
        // From nothing: everything open before the block must die.
        assert_eq!(state_action(None, &set(std::slice::from_ref(&server))), StateAction::FlushAll);
        // Adding the tunnel to the same server: nothing removed, nothing flushed.
        let before = set(&[server.clone(), gw.clone()]);
        assert_eq!(state_action(Some(&before), &set(&[server.clone(), gw.clone(), tun.clone()])), StateAction::Keep);
        // The same rules again (a refresh): keep.
        assert_eq!(state_action(Some(&before), &before), StateAction::Keep);
        // A server replaced: only states to the old server die.
        let moved = Allow::Endpoint(ip("203.0.113.8"), 443);
        assert_eq!(
            state_action(Some(&before), &set(&[moved.clone(), gw.clone()])),
            StateAction::KillHosts(vec![ip("203.0.113.7")])
        );
        // The TUN device removed: flush everything.
        let with_tun = set(&[server.clone(), tun.clone()]);
        assert_eq!(state_action(Some(&with_tun), &set(std::slice::from_ref(&server))), StateAction::FlushAll);
        // A gateway that is gone kills its states; the server stays allowed and is left alone.
        let old_gw = set(&[server.clone(), gw.clone()]);
        assert_eq!(
            state_action(Some(&old_gw), &set(std::slice::from_ref(&server))),
            StateAction::KillHosts(vec![ip("192.168.1.1")])
        );
    }

    #[test]
    fn root_access_withdrawn_flushes_everything() {
        // Session to Held: the tunnel and root's direct access go.
        let session = engaged(Phase::Session { tun: "utun4".into() }, vec![(ip("203.0.113.7"), 443)]);
        let held = engaged(Phase::Held, vec![(ip("203.0.113.7"), 443)]);
        assert_eq!(state_action(Some(&session.allowed()), &held.allowed()), StateAction::FlushAll);
        // Held to Boot (the Start step before the TUN exists): root DNS goes.
        let boot = engaged(Phase::Boot, vec![(ip("203.0.113.7"), 443)]);
        assert_eq!(state_action(Some(&held.allowed()), &boot.allowed()), StateAction::FlushAll);
        // Boot to Session (the second load of a Start): only additions, nothing flushed.
        assert_eq!(state_action(Some(&boot.allowed()), &session.allowed()), StateAction::Keep);
        // Held with a GitHub address that goes away: only that address's states die.
        let gh = Engaged::new(Phase::Held, vec![], None, vec![ip("140.82.112.3")]);
        let no_gh = Engaged::new(Phase::Held, vec![], None, vec![]);
        assert_eq!(
            state_action(Some(&gh.allowed()), &no_gh.allowed()),
            StateAction::KillHosts(vec![ip("140.82.112.3")])
        );
    }

    #[test]
    fn engaged_items_match_the_phase() {
        let e = engaged(Phase::Session { tun: "utun4".into() }, vec![(ip("203.0.113.7"), 443)]);
        assert_eq!(
            e.allowed(),
            set(&[Allow::Endpoint(ip("203.0.113.7"), 443), Allow::Tun("utun4".into()), Allow::RootAll])
        );
        let held = Engaged::new(Phase::Held, vec![], None, vec![ip("140.82.112.3")]);
        assert_eq!(held.allowed(), set(&[Allow::RootDns, Allow::Github(ip("140.82.112.3"))]));
        assert_eq!(engaged(Phase::Boot, vec![]).allowed(), BTreeSet::new());
    }

    #[test]
    fn phase_names_are_the_status_strings() {
        assert_eq!(Phase::Boot.name(), "boot");
        assert_eq!(Phase::Held.name(), "held");
        assert_eq!(Phase::Session { tun: "utun0".into() }.name(), "session");
    }

    #[test]
    fn tun_name_is_strict() {
        assert!(valid_tun_name("utun0"));
        assert!(valid_tun_name("utun12"));
        assert!(!valid_tun_name("utun"));
        assert!(!valid_tun_name("en0"));
        assert!(!valid_tun_name("utun0 all\npass"));
        assert!(!valid_tun_name("utun0;"));
    }

    #[test]
    fn finds_tun_interface_in_route_output() {
        let out = "   route to: 1.1.1.1\n  interface: utun4\n      flags: <UP,GATEWAY>\n";
        assert_eq!(tun_interface(out).as_deref(), Some("utun4"));
        assert_eq!(tun_interface("  interface: en0\n"), None);
        assert_eq!(tun_interface(""), None);
    }

    #[test]
    fn physical_gateway_is_read_only_off_the_tunnel() {
        let physical = "   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n";
        assert_eq!(physical_gateway(physical), Some(Ipv4Addr::new(192, 168, 1, 1)));
        // While the TUN holds the default route, its address is not the physical gateway.
        let tunnel = "   route to: default\n    gateway: 198.18.0.1\n  interface: utun4\n";
        assert_eq!(physical_gateway(tunnel), None);
        assert_eq!(physical_gateway("  interface: en0\n"), None);
    }

    #[test]
    fn pf_token_and_status_are_parsed() {
        assert_eq!(parse_token("pf enabled\nToken : 1234567\n").as_deref(), Some("1234567"));
        assert_eq!(parse_token("pf already enabled\n"), None);
        assert!(info_enabled("Status: Enabled for 0 days 00:00:12   Debug: Urgent\n"));
        assert!(!info_enabled("Status: Disabled\n"));
        assert!(main_references_anchor("anchor \"dev.veil\" quick all\nanchor \"com.apple/*\" all\n"));
        assert!(!main_references_anchor("anchor \"com.apple/*\" all\n"));
    }

    #[test]
    fn state_modes_let_the_app_read_updates_and_nothing_else() {
        // Traverse-only state directory, readable update folder, private cache file.
        assert_eq!(STATE_DIR_MODE, 0o711);
        assert_eq!(UPDATE_DIR_MODE, 0o755);
        assert_eq!(PERSIST_FILE_MODE, 0o600);
        // No one but root may write the state directory, and others cannot list it (no group/other r bit).
        assert_eq!(STATE_DIR_MODE & 0o022, 0);
        assert_eq!(STATE_DIR_MODE & 0o044, 0);
        // Others may traverse it by name.
        assert_ne!(STATE_DIR_MODE & 0o001, 0);
    }

    #[test]
    fn persist_file_round_trips_and_has_only_ips() {
        let f = PersistFile::from_endpoints(&[(ip("203.0.113.7"), 443), (ip("2001:db8::7"), 443)], "/Applications/Veil.app".into())
            .unwrap();
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(
            json,
            r#"{"ips":["203.0.113.7","2001:db8::7"],"port":443,"bundle":"/Applications/Veil.app"}"#
        );
        assert_eq!(parse_persist(&json), Persisted::Armed(f.clone()));
        assert_eq!(f.endpoints(), vec![(ip("203.0.113.7"), 443), (ip("2001:db8::7"), 443)]);
        // Mixed ports cannot share one file.
        assert!(PersistFile::from_endpoints(&[(ip("203.0.113.7"), 443), (ip("203.0.113.8"), 8443)], "/a".into()).is_none());
        assert!(PersistFile::from_endpoints(&[], "/a".into()).is_none());
    }

    #[test]
    fn corrupt_persist_files_are_corrupt_not_absent() {
        let good = r#"{"ips":["203.0.113.7"],"port":443,"bundle":"/Applications/Veil.app"}"#;
        assert!(matches!(parse_persist(good), Persisted::Armed(_)));
        for bad in [
            "",
            "not json",
            r#"{"ips":[],"port":443,"bundle":"/Applications/Veil.app"}"#,
            r#"{"ips":["198.18.0.2"],"port":443,"bundle":"/Applications/Veil.app"}"#,
            r#"{"ips":["203.0.113.7"],"port":0,"bundle":"/Applications/Veil.app"}"#,
            r#"{"ips":["203.0.113.7"],"port":443,"bundle":"Veil.app"}"#,
            r#"{"ips":["vpn.example.com"],"port":443,"bundle":"/Applications/Veil.app"}"#,
            r#"{"ips":["203.0.113.7"],"bundle":"/Applications/Veil.app"}"#,
        ] {
            assert_eq!(parse_persist(bad), Persisted::Corrupt, "{bad}");
        }
    }

    #[test]
    fn boot_plan_table() {
        let armed = Persisted::Armed(PersistFile {
            ips: vec![ip("203.0.113.7")],
            port: 443,
            bundle: "/Applications/Veil.app".into(),
        });
        let server = vec![(ip("203.0.113.7"), 443)];
        let anchor = "pass out quick inet proto { tcp udp } to 198.51.100.9 port 443 keep state\n";
        let anchor_servers = vec![(ip("198.51.100.9"), 443)];
        // Reboot (empty kernel): armed with the bundle present blocks from the cache only.
        assert_eq!(boot_plan("", &armed, true), BootPlan::Boot(server.clone()));
        // Armed but the app is gone: forget the cache, block nothing.
        assert_eq!(boot_plan("", &armed, false), BootPlan::Forget);
        // Not armed: nothing.
        assert_eq!(boot_plan("", &Persisted::Absent, true), BootPlan::Nothing);
        // Corrupt cache after a reboot: full block with no server (fail closed).
        assert_eq!(boot_plan("", &Persisted::Corrupt, true), BootPlan::Boot(vec![]));
        // The helper restarted while rules are in the kernel: adopt them as Held.
        assert_eq!(boot_plan(anchor, &armed, true), BootPlan::Adopt(server));
        assert_eq!(boot_plan(anchor, &Persisted::Absent, true), BootPlan::Adopt(anchor_servers.clone()));
        assert_eq!(boot_plan(anchor, &Persisted::Corrupt, false), BootPlan::Adopt(anchor_servers));
        // Whitespace only is an empty kernel.
        assert_eq!(boot_plan("\n  \n", &Persisted::Absent, true), BootPlan::Nothing);
    }

    #[test]
    fn servers_are_read_back_from_an_anchor() {
        // As rendered.
        let r = render(&engaged(Phase::Session { tun: "utun4".into() }, vec![(ip("203.0.113.7"), 443)]));
        assert_eq!(servers_in_anchor(&r), vec![(ip("203.0.113.7"), 443)]);
        // As pf may print it, with "=" and the protocols split.
        let printed = "pass out quick inet proto tcp from any to 203.0.113.7 port = 443 keep state\n\
                       pass out quick inet proto udp from any to 203.0.113.7 port = 443 keep state\n\
                       pass out quick inet proto udp from any port = 68 to 192.168.1.1 port = 67 keep state\n\
                       pass out quick proto tcp from any to 203.0.113.9 port = 443 user = 0 keep state\n";
        assert_eq!(servers_in_anchor(printed), vec![(ip("203.0.113.7"), 443)]);
    }
}
