//! Kill switch on macOS, enforced by the packet filter (pf) and not only by the engine.
//!
//! While a TUN session runs with the kill switch on, pf blocks every packet except:
//! loopback, DHCP, the VPN server itself and the TUN device. Unlike the engine's standby,
//! this keeps holding when the app or the helper dies: the rules stay until an explicit Stop.
//!
//! The rules are plain text built by [`render`]. Only [`apply`], [`flush_or_noop`],
//! [`problems`] and [`release`] touch the system.
//!
//! Lifecycle of the block, as the helper daemon drives it (daemon_unix.rs):
//! - **Off**: no rules, the anchor is empty. The start state, and the state after a Stop.
//! - **Engaged, server only**: the first step of a Start. Only the VPN server endpoints pass.
//!   The rules change in one load (the anchor is replaced atomically), so there is no gap.
//! - **Engaged, server and TUN**: once the engine has its TUN device. A second load of the same kind.
//! - **Replace**: any later change is one load. Open states are killed only where [`state_action`]
//!   says the new rules no longer allow them.
//! - **Lift**: only an explicit Stop, or a Start without the kill switch (the app sends it only
//!   when the setting is off). Both flush the anchor and release the pf reference.
//!   A dead app, a dead engine, a dead helper or a reboot never lift it.
//! - **Repair**: the watchdog re-applies the same rules when pf was disabled, the main ruleset no
//!   longer names the anchor, or the anchor differs from what was loaded. It never flushes states.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

/// The pf anchor Veil owns. Nothing else is written to it.
pub const ANCHOR: &str = "dev.veil";

/// Directory on the system volume where the helper keeps its generated files (root only).
#[cfg(target_os = "macos")]
const STATE_DIR: &str = "/Library/Application Support/dev.veil.helper";

/// True for a name pf can take in a rule: `utunN` only, so nothing from the outside
/// can be spliced into the ruleset.
pub fn valid_tun_name(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// What the rules let through, one item each. Comparing two sets tells what a change removes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Allow {
    /// The VPN server, by address and port.
    Endpoint(IpAddr, u16),
    /// The TUN device, by name.
    Tun(String),
    /// The physical gateway, for unicast DHCP renewals.
    Gateway(Ipv4Addr),
}

/// The rules of one engaged block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engaged {
    pub servers: Vec<(IpAddr, u16)>,
    pub tun: Option<String>,
    pub gateway: Option<Ipv4Addr>,
    /// The anchor as pf reported it right after the rules were loaded. The watchdog compares
    /// the live anchor with this text. Empty until the rules are loaded.
    pub loaded: String,
}

impl Engaged {
    pub fn new(servers: Vec<(IpAddr, u16)>, tun: Option<String>, gateway: Option<Ipv4Addr>) -> Self {
        Self { servers, tun, gateway, loaded: String::new() }
    }

    /// The items these rules let through.
    pub fn allowed(&self) -> BTreeSet<Allow> {
        let mut set: BTreeSet<Allow> = self.servers.iter().map(|(ip, port)| Allow::Endpoint(*ip, *port)).collect();
        if let Some(tun) = &self.tun {
            set.insert(Allow::Tun(tun.clone()));
        }
        if let Some(gw) = self.gateway {
            set.insert(Allow::Gateway(gw));
        }
        set
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn rules(&self) -> String {
        render(&self.servers, self.tun.as_deref(), self.gateway)
    }
}

/// The anchor's rules. pf takes the first rule that matches, and every pass rule here is
/// `quick`, so the order is the policy: loopback and DHCP first, then the VPN server, then the
/// TUN device, and the catch-all block last. `tun` is `None` before the TUN device exists: then
/// only the VPN server is reachable, so the engine can connect, and nothing else leaves the machine.
pub fn render(servers: &[(IpAddr, u16)], tun: Option<&str>, gateway: Option<Ipv4Addr>) -> String {
    let mut r =
        String::from("# Veil kill switch (generated). The first matching rule decides; the last rule blocks.\n");
    r.push_str("pass quick on lo0 all\n");
    // DHCP client traffic only: lease requests and rebinds to broadcast, renewals to the gateway
    // when it is known. Any other UDP between ports 67 and 68 stays blocked.
    r.push_str("pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 keep state\n");
    if let Some(gw) = gateway {
        r.push_str(&format!("pass out quick inet proto udp from any port 68 to {gw} port 67 keep state\n"));
    }
    r.push_str("pass in quick inet proto udp from any port 67 to any port 68 keep state\n");
    for (ip, port) in servers {
        let family = if ip.is_ipv4() { "inet" } else { "inet6" };
        r.push_str(&format!("pass out quick {family} proto {{ tcp udp }} to {ip} port {port} keep state\n"));
    }
    if let Some(tun) = tun {
        debug_assert!(valid_tun_name(tun));
        r.push_str(&format!("pass out quick on {tun} all keep state\n"));
        r.push_str(&format!("pass in quick on {tun} all keep state\n"));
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
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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
    /// Kill every state. Used when the block goes from nothing to something (connections opened
    /// before it were never checked by it), and when the TUN device goes away.
    FlushAll,
    /// Kill the states to and from these hosts only. Used when a server or gateway is no longer
    /// allowed; the tunnel's other connections are left alone.
    KillHosts(Vec<IpAddr>),
    /// Nothing that was allowed is removed: flush nothing.
    Keep,
}

/// Decides [`StateAction`] for a change from `old` rules (None when no block was engaged by this
/// helper) to `new` rules. The rule is "flush only when the rules become stricter": adding an item
/// (a TUN device, a second server) keeps everything open. Removing one kills what it allowed.
pub fn state_action(old: Option<&BTreeSet<Allow>>, new: &BTreeSet<Allow>) -> StateAction {
    let Some(old) = old else { return StateAction::FlushAll };
    let removed: Vec<&Allow> = old.difference(new).collect();
    if removed.is_empty() {
        return StateAction::Keep;
    }
    if removed.iter().any(|a| matches!(a, Allow::Tun(_))) {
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
        Allow::Endpoint(ip, _) => Some(*ip),
        Allow::Gateway(gw) => Some(IpAddr::V4(*gw)),
        Allow::Tun(_) => None,
    }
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

#[cfg(target_os = "macos")]
fn prepare_state_dir() -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(STATE_DIR).context("create kill switch state dir")?;
    std::fs::set_permissions(STATE_DIR, std::fs::Permissions::from_mode(0o700))?;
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

/// Interface pf passes for the TUN device. Off macOS there is no packet filter, so there is no TUN to put in rules.
#[cfg(not(target_os = "macos"))]
pub fn current_tun() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn write_root_file(path: &str, content: &str) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, content).with_context(|| format!("write {tmp}"))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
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

    #[test]
    fn blocks_everything_except_server_and_tun() {
        let r = render(&[(ip("203.0.113.7"), 443)], Some("utun4"), None);
        assert!(r.contains("pass out quick inet proto { tcp udp } to 203.0.113.7 port 443 keep state"));
        assert!(r.contains("pass out quick on utun4 all keep state"));
        assert!(r.contains("pass quick on lo0 all"));
        // The catch-all block comes last, so every pass rule above it wins.
        let block = r.find("block drop quick all").unwrap();
        assert!(block > r.find("pass out quick on utun4").unwrap());
        assert_eq!(r.matches("block drop").count(), 1);
    }

    #[test]
    fn block_is_quick_and_the_last_rule() {
        for tun in [None, Some("utun4")] {
            let r = render(&[(ip("2001:db8::1"), 1080)], tun, Some(Ipv4Addr::new(192, 168, 1, 1)));
            let rules = rule_lines(&r);
            assert_eq!(*rules.last().unwrap(), "block drop quick all");
            // Every rule is quick, so the first match is final.
            assert!(rules.iter().all(|l| l.contains(" quick ")), "{rules:?}");
            // Only the block is a block.
            assert_eq!(rules.iter().filter(|l| l.starts_with("block")).count(), 1);
        }
    }

    #[test]
    fn before_tun_only_the_server_is_reachable() {
        let r = render(&[(ip("2001:db8::1"), 1080)], None, None);
        assert!(r.contains("pass out quick inet6 proto { tcp udp } to 2001:db8::1 port 1080 keep state"));
        assert!(!r.contains("utun"));
        assert!(r.ends_with("block drop quick all\n"));
    }

    #[test]
    fn dhcp_is_limited_to_broadcast_and_the_gateway() {
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let r = render(&[], None, Some(gw));
        assert!(r.contains("pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 keep state"));
        assert!(r.contains("pass out quick inet proto udp from any port 68 to 192.168.1.1 port 67 keep state"));
        // Without a known gateway, only the broadcast rule is there (lease rebinds still work).
        let no_gw = render(&[], None, None);
        assert!(no_gw.contains("to 255.255.255.255 port 67"));
        assert!(!no_gw.contains("port 68 to 192.168."));
        // No rule lets arbitrary UDP between ports 67 and 68 out.
        assert!(!r.contains("from any port 68 to any"));
        assert!(!no_gw.contains("from any port 68 to any"));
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
        let refused = [
            "198.18.0.2",
            "198.19.255.254",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
        ];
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

    fn set(items: &[Allow]) -> BTreeSet<Allow> {
        items.iter().cloned().collect()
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
    fn engaged_items_match_the_rules() {
        let e = Engaged::new(vec![(ip("203.0.113.7"), 443)], Some("utun4".into()), None);
        assert_eq!(e.allowed(), set(&[Allow::Endpoint(ip("203.0.113.7"), 443), Allow::Tun("utun4".into())]));
        assert!(e.rules().contains("pass out quick on utun4 all keep state"));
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
}
