//! Kill switch: Veil's rules keep the machine's traffic off the physical network unless a phase allows it.
//!
//! One backend writes the rules on each platform: [`pf`] (the macOS packet filter), [`nft`] (Linux
//! nftables) or [`wfp`] (the Windows Filtering Platform). [`SUPPORTED`] says whether this build has one.
//! All render the same phases:
//! - **Session**: the engine runs. The TUN device passes, and so does the helper's own root traffic:
//!   direct connections, direct DNS and the connection to the server.
//! - **Held**: no engine. Root DNS passes so names resolve, and, when the GitHub setting is on, root
//!   TCP/443 to the three GitHub hosts. Nothing else leaves.
//! - **Boot**: the server addresses only, no DNS. The first load of a Start (before the TUN device
//!   exists), and the block restored at boot from `killswitch.json`.
//!
//! Every phase also passes loopback, DHCP, the local network and multicast, so mDNS and printer
//! discovery work. This file holds the state machine and the parts that compile on every OS.
//!
//! Transitions (driven by daemon.rs; the decisions are in this file):
//! - **Start**: Boot (server addresses) → Session, two loads. The first load never leaves a gap.
//! - **Release**, the watcher (client exit, engine death) and a failed TUN: Session → Held. Never Off.
//! - **Stop**, the explicit request only: → Off. Also a Start without the kill switch.
//! - **Boot**: [`boot_plan`] decides from the kernel's copy of the rules and `killswitch.json`.
//! - **Repair**: the watchdog re-applies the same rules when the kernel's copy differs from what was loaded.
//!
//! A dead app, a dead engine, a dead helper or a reboot never lift the rules. Only Stop does.
//! Open states are killed only where [`state_action`] says so (pf only: nftables keeps no states, and WFP
//! checks open connections again by itself).

pub mod nft;
pub mod pf;
pub mod wfp;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

pub use pf::ANCHOR;

/// True where this build can enforce the kill switch: the packet filter on macOS, nftables on Linux, the
/// Windows Filtering Platform on Windows.
pub const SUPPORTED: bool = cfg!(any(target_os = "macos", target_os = "linux", windows));

/// The backend of this platform. The facade functions below forward to it.
#[cfg(target_os = "linux")]
use self::nft as backend;
#[cfg(not(any(target_os = "linux", windows)))]
use self::pf as backend;
#[cfg(windows)]
use self::wfp as backend;

/// The rules for one block in this platform's syntax: pf on macOS, nftables on Linux, one line per filter
/// on Windows (without the TUN's, which need its adapter).
pub fn render_rules(e: &Engaged) -> String {
    #[cfg(target_os = "linux")]
    {
        nft::render_nft(e)
    }
    #[cfg(windows)]
    {
        wfp::canonical(&wfp::render_wfp(e, None))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        pf::render(e)
    }
}

/// Directory on the system volume where the helper keeps its generated files (root only). On Windows the
/// folder follows %ProgramData% (`windows::state_dir`).
#[cfg(target_os = "macos")]
pub const STATE_DIR: &str = "/Library/Application Support/dev.veil.helper";
#[cfg(not(any(target_os = "macos", windows)))]
pub const STATE_DIR: &str = "/var/lib/veil-helper";

/// The cache of server addresses for "block after reboot", inside [`STATE_DIR`].
const PERSIST_FILE: &str = "killswitch.json";

/// Written into the rules of the boot block, so a restarted helper knows the kernel holds Boot and not Held.
pub const BOOT_MARKER: &str = "veil:boot";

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
    /// Tailscale's own addresses on its device (Session only). Always part of a session, without a setting.
    Tailscale,
}

/// Tailscale's address ranges. 100.64.0.0/10 is also used by carriers for NAT, so every rule for it is bound
/// to a virtual device: nothing here can leave through Wi-Fi or Ethernet.
pub const TAILSCALE_V4: &str = "100.64.0.0/10";
pub const TAILSCALE_V6: &str = "fd7a:115c:a1e0::/48";
/// Tailscale's DNS. It forwards questions outside the tunnel, so it stays blocked.
pub const TAILSCALE_DNS: [&str; 2] = ["100.100.100.100", "fd7a:115c:a1e0::53"];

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
                set.insert(Allow::Tailscale);
            }
            Phase::Held => {
                set.insert(Allow::RootDns);
                set.extend(self.github.iter().map(|ip| Allow::Github(*ip)));
            }
        }
        set
    }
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
    if removed.iter().any(|a| matches!(a, Allow::Tun(_) | Allow::RootAll | Allow::RootDns | Allow::Tailscale)) {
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
        Allow::Tun(_) | Allow::RootAll | Allow::RootDns | Allow::Tailscale => None,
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

/// The table for start-up. `kernel` is the rules the kernel holds now (empty after a reboot),
/// `file` what `killswitch.json` says, and `bundle_exists` whether the app it names is still there
/// (an unreachable folder counts as there: the block stays).
pub fn boot_plan(kernel: &str, file: &Persisted, bundle_exists: bool) -> BootPlan {
    if !kernel.trim().is_empty() {
        let servers = match file {
            Persisted::Armed(f) => f.endpoints(),
            _ => servers_in_kernel(kernel),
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

/// Puts `next` in place (see the backends). The previous rules stay in force until the load succeeds.
pub fn apply(token: Option<String>, next: Engaged, action: &StateAction) -> Applied {
    backend::apply(token, next, action)
}

/// What is wrong with the rules in the kernel, read without changing anything. Empty when all is well.
pub fn problems(block: &Engaged) -> anyhow::Result<Vec<&'static str>> {
    backend::problems(block)
}

/// Removes Veil's rules (Off). Only an explicit Stop, or a Start without the kill switch, calls it.
pub fn flush() -> anyhow::Result<()> {
    backend::flush()
}

/// The rules the kernel holds now, as text. Empty when there are none, or the backend cannot say.
pub fn kernel_anchor() -> String {
    backend::kernel_anchor()
}

/// Releases the reference the backend holds for an engaged block. Only pf holds one.
pub fn release(token: String) {
    backend::release(token)
}

/// The TUN device the kernel sends the internet through, once the engine's TUN is up. `engine_tun`
/// is the name the engine gave its device; the backend decides how to check it.
pub fn current_tun(engine_tun: &str) -> Option<String> {
    backend::current_tun(engine_tun)
}

/// The physical gateway the kernel would use now, or None while a TUN holds the default route.
pub fn current_gateway() -> Option<Ipv4Addr> {
    backend::current_gateway()
}

/// Lift the rules from the daemon's async code. Where there is no backend there is nothing to lift.
pub async fn flush_or_noop() -> anyhow::Result<()> {
    tokio::task::spawn_blocking(flush).await?
}

/// The phase to adopt from rules the kernel still holds when the helper starts. The boot block keeps its
/// phase; anything else (a session, or pf's anchor, which carries no marker) is held.
pub fn adopted_phase(kernel: &str) -> Phase {
    if kernel.contains(BOOT_MARKER) { Phase::Boot } else { Phase::Held }
}

/// The server endpoints the kernel's rules let through, read from the text of the rules. Each parser
/// recognises only its own printed form, so the lines of all are collected.
pub fn servers_in_kernel(text: &str) -> Vec<(IpAddr, u16)> {
    let mut out = pf::servers_in_anchor(text);
    for endpoint in nft::servers_in_table(text).into_iter().chain(wfp::servers_in_wfp(text)) {
        if !out.contains(&endpoint) {
            out.push(endpoint);
        }
    }
    out
}

/// Whether the app named in `killswitch.json` is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleState {
    /// The bundle exists.
    Present,
    /// Its folder exists and the bundle does not: the app was removed, so the boot block is cancelled.
    Gone,
    /// Its folder cannot be reached (an unmounted or encrypted home): the boot block stays (fail closed).
    Unreachable,
}

/// The state of the app bundle at `path`. Only "the folder exists and the entry does not" is [`BundleState::Gone`].
pub fn bundle_state(path: &Path) -> BundleState {
    match std::fs::symlink_metadata(path) {
        Ok(_) => BundleState::Present,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match path.parent() {
            Some(parent) if std::fs::metadata(parent).is_ok_and(|m| m.is_dir()) => BundleState::Gone,
            _ => BundleState::Unreachable,
        },
        Err(_) => BundleState::Unreachable,
    }
}

/// Creates the state directory and sets [`STATE_DIR_MODE`] (see the comment on that constant).
#[cfg(unix)]
fn prepare_state_dir() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(STATE_DIR).context("create kill switch state dir")?;
    std::fs::set_permissions(STATE_DIR, std::fs::Permissions::from_mode(STATE_DIR_MODE))?;
    Ok(())
}

/// Result of [`apply`]. `token` is the pf reference the helper holds afterwards. `rules` is set
/// once the anchor holds the new rules, even if a later step failed; `error` says what failed.
pub struct Applied {
    pub token: Option<String>,
    pub rules: Option<Engaged>,
    pub error: Option<anyhow::Error>,
}

/// Path of the cache file (root only).
#[cfg(not(windows))]
pub fn persist_path() -> String {
    format!("{STATE_DIR}/{PERSIST_FILE}")
}

/// Path of the cache file (SYSTEM and administrators only).
#[cfg(windows)]
pub fn persist_path() -> String {
    crate::windows::state_dir().join(PERSIST_FILE).to_string_lossy().into_owned()
}

/// Whether the block was turned off explicitly since the machine started, so that a helper that starts
/// again must not restore the boot block. Only Windows can tell (see `wfp::lifted_since_boot`).
pub fn lifted_since_boot() -> bool {
    #[cfg(windows)]
    {
        wfp::lifted_since_boot()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Removes a boot block whose cache is gone (deleted by hand), so that it does not come back at every start.
/// Only Windows keeps one outside the cache. Returns whether there was one.
pub fn remove_orphaned_boot_block() -> anyhow::Result<bool> {
    #[cfg(windows)]
    {
        let found = wfp::persistent_installed()?;
        if found {
            wfp::set_persistent(None)?;
        }
        Ok(found)
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// While a TUN runs without the kill switch: keeps name lookups inside the tunnel (`Some`, its device), or
/// stops doing so. Only Windows needs it, where the system asks the resolvers of every adapter.
pub fn dns_guard(engine_tun: Option<&str>) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        wfp::dns_guard(engine_tun)
    }
    #[cfg(not(windows))]
    {
        let _ = engine_tun;
        Ok(())
    }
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

/// Reads the cache file as the helper would trust it: a regular file (no link) that belongs to SYSTEM or the
/// administrators. Anything else that exists is corrupt, not absent.
#[cfg(windows)]
pub fn read_persist() -> Persisted {
    use std::io::Read;
    let path = persist_path();
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Persisted::Absent,
        Err(_) => return Persisted::Corrupt,
    }
    let text = crate::windows_native::open_trusted_file(Path::new(&path)).and_then(|f| {
        let mut text = String::new();
        // The file holds a few addresses: anything longer is not ours.
        f.take(1 << 20).read_to_string(&mut text)?;
        Ok(text)
    });
    match text {
        Ok(text) => parse_persist(&text),
        Err(_) => Persisted::Corrupt,
    }
}

/// Writes the cache file and arms the filters that hold the block from the next start (see [`wfp`]). When the
/// filters cannot be set, the previous file (or none) is put back, so both always say the same.
#[cfg(windows)]
pub fn write_persist(file: &PersistFile) -> anyhow::Result<()> {
    let path = persist_path();
    let previous = std::fs::read(&path).ok();
    write_protected_file(&path, &serde_json::to_vec(file)?)?;
    if let Err(e) = wfp::set_persistent(Some(&file.endpoints())) {
        let _ = match previous {
            Some(old) => write_protected_file(&path, &old),
            None => std::fs::remove_file(&path).map_err(Into::into),
        };
        return Err(e.context("arm the block after reboot"));
    }
    Ok(())
}

/// Replaces a file in the helper's protected state folder in one step. The folder's access list, which the
/// file inherits, keeps everyone but SYSTEM and the administrators out.
#[cfg(windows)]
fn write_protected_file(path: &str, content: &[u8]) -> anyhow::Result<()> {
    let state = crate::windows::state_dir();
    crate::windows_native::ensure_protected_dir(&state, crate::windows_plan::STATE_DIR_SDDL)?;
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, content).with_context(|| format!("write {tmp}"))?;
    crate::windows_native::move_replace(Path::new(&tmp), Path::new(path))
}

/// Removes the cache file (disarms "block after reboot"). A missing file is not an error.
pub fn remove_persist() -> anyhow::Result<()> {
    // The filters first: a file without them only blocks less than it says, never the other way round.
    #[cfg(windows)]
    wfp::set_persistent(None).context("disarm the block after reboot")?;
    match std::fs::remove_file(persist_path()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context("remove killswitch.json"),
    }
}

/// Rewrites the cache with new endpoints, keeping its bundle, when the setting is armed.
/// Returns whether it was armed.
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

    /// An absolute path of an installed app on the system the tests run on.
    const BUNDLE: &str = if cfg!(windows) { "C:/Program Files/Veil/veil-app.exe" } else { "/Applications/Veil.app" };

    fn engaged(phase: Phase, servers: Vec<(IpAddr, u16)>) -> Engaged {
        Engaged::new(phase, servers, None, Vec::new())
    }

    fn set(items: &[Allow]) -> BTreeSet<Allow> {
        items.iter().cloned().collect()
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
            set(&[Allow::Endpoint(ip("203.0.113.7"), 443), Allow::Tun("utun4".into()), Allow::RootAll, Allow::Tailscale])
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
        let f = PersistFile::from_endpoints(&[(ip("203.0.113.7"), 443), (ip("2001:db8::7"), 443)], BUNDLE.into())
            .unwrap();
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(
            json,
            format!(r#"{{"ips":["203.0.113.7","2001:db8::7"],"port":443,"bundle":"{BUNDLE}"}}"#)
        );
        assert_eq!(parse_persist(&json), Persisted::Armed(f.clone()));
        assert_eq!(f.endpoints(), vec![(ip("203.0.113.7"), 443), (ip("2001:db8::7"), 443)]);
        // Mixed ports cannot share one file.
        assert!(PersistFile::from_endpoints(&[(ip("203.0.113.7"), 443), (ip("203.0.113.8"), 8443)], "/a".into()).is_none());
        assert!(PersistFile::from_endpoints(&[], "/a".into()).is_none());
    }

    #[test]
    fn corrupt_persist_files_are_corrupt_not_absent() {
        let good = r#"{"ips":["203.0.113.7"],"port":443,"bundle":"BUNDLE"}"#;
        assert!(matches!(parse_persist(&good.replace("BUNDLE", BUNDLE)), Persisted::Armed(_)));
        for bad in [
            "",
            "not json",
            r#"{"ips":[],"port":443,"bundle":"BUNDLE"}"#,
            r#"{"ips":["198.18.0.2"],"port":443,"bundle":"BUNDLE"}"#,
            r#"{"ips":["203.0.113.7"],"port":0,"bundle":"BUNDLE"}"#,
            r#"{"ips":["203.0.113.7"],"port":443,"bundle":"Veil.app"}"#,
            r#"{"ips":["vpn.example.com"],"port":443,"bundle":"BUNDLE"}"#,
            r#"{"ips":["203.0.113.7"],"bundle":"BUNDLE"}"#,
        ] {
            let bad = &bad.replace("BUNDLE", BUNDLE);
            assert_eq!(parse_persist(bad), Persisted::Corrupt, "{bad}");
        }
    }

    #[test]
    fn boot_plan_table() {
        let armed = Persisted::Armed(PersistFile {
            ips: vec![ip("203.0.113.7")],
            port: 443,
            bundle: BUNDLE.into(),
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
    fn adopted_phase_reads_the_boot_marker_only() {
        assert_eq!(adopted_phase("table inet veil {\n\t\tcounter drop comment \"veil:boot\"\n}\n"), Phase::Boot);
        assert_eq!(adopted_phase("counter drop comment \"veil:session\""), Phase::Held);
        assert_eq!(adopted_phase("counter drop comment \"veil:held\""), Phase::Held);
        // pf's anchor has no marker: it is held, as before.
        assert_eq!(adopted_phase(&pf::render(&engaged(Phase::Boot, vec![(ip("203.0.113.7"), 443)]))), Phase::Held);
    }

    #[test]
    fn servers_in_kernel_reads_either_printed_form() {
        let nft = "\t\tip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept\n";
        let pf = "pass out quick inet proto { tcp udp } to 198.51.100.9 port 443 keep state\n";
        assert_eq!(servers_in_kernel(nft), vec![(ip("203.0.113.7"), 443)]);
        assert_eq!(servers_in_kernel(pf), vec![(ip("198.51.100.9"), 443)]);
    }

    #[test]
    fn bundle_state_tells_gone_from_unreachable() {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("veil-bundle-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let app = dir.join("Veil.AppImage");
        // The folder exists and the file does not: the app was removed.
        assert_eq!(bundle_state(&app), BundleState::Gone);
        // The file exists.
        std::fs::write(&app, b"x").unwrap();
        assert_eq!(bundle_state(&app), BundleState::Present);
        // The folder itself is missing: the boot block must not be cancelled.
        assert_eq!(bundle_state(&dir.join("missing/Veil.AppImage")), BundleState::Unreachable);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_cache_path_is_fixed_per_platform() {
        #[cfg(target_os = "linux")]
        assert_eq!(persist_path(), "/var/lib/veil-helper/killswitch.json");
        #[cfg(target_os = "macos")]
        assert_eq!(persist_path(), "/Library/Application Support/dev.veil.helper/killswitch.json");
        #[cfg(windows)]
        assert!(persist_path().ends_with(r"\Veil\helper\killswitch.json"), "{}", persist_path());
        assert_eq!(SUPPORTED, cfg!(any(target_os = "macos", target_os = "linux", windows)));
    }
}
