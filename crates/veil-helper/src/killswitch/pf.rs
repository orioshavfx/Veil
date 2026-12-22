//! The macOS packet filter (pf) backend of the kill switch.
//!
//! The rules live in the anchor [`ANCHOR`], and the main ruleset names it so the rules are evaluated
//! first. [`render`] writes the rules: it is pure and compiled on every OS, so its tests run anywhere.
//! Everything that runs `pfctl` is macOS only. Off macOS the functions here are inert stubs.

use super::*;

/// The pf anchor Veil owns. Nothing else is written to it.
pub const ANCHOR: &str = "dev.veil";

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
            if e.tailscale {
                push_tailscale(&mut r);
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

/// Tailscale's address ranges. 100.64.0.0/10 is also used by carriers for NAT, so these rules
/// name utun devices only: nothing here can leave through Wi-Fi or Ethernet.
const TAILSCALE_V4: &str = "100.64.0.0/10";
const TAILSCALE_V6: &str = "fd7a:115c:a1e0::/48";
/// Tailscale's DNS. It forwards questions outside the tunnel as root, so it stays blocked.
const TAILSCALE_DNS: [(&str, &str); 2] = [("inet", "100.100.100.100"), ("inet6", "fd7a:115c:a1e0::53")];

/// "Allow Tailscale": traffic between two Tailscale addresses on a utun device, both ways.
/// The utun number changes between connects, so all of them are named.
fn push_tailscale(r: &mut String) {
    for (family, dns) in TAILSCALE_DNS {
        r.push_str(&format!("block drop out quick {family} proto {{ tcp udp }} to {dns} port 53\n"));
    }
    let utuns: Vec<String> = (0..64).map(|n| format!("utun{n}")).collect();
    let utuns = utuns.join(" ");
    for (family, net) in [("inet", TAILSCALE_V4), ("inet6", TAILSCALE_V6)] {
        r.push_str(&format!("pass out quick on {{ {utuns} }} {family} from {net} to {net} keep state\n"));
        r.push_str(&format!("pass in quick on {{ {utuns} }} {family} from {net} to {net} keep state\n"));
    }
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

/// The server endpoints that an anchor's text lets through (`pass ... proto { tcp udp } to IP port N`).
/// Used only when the cache is not usable and the kernel still holds the rules.
pub fn servers_in_anchor(text: &str) -> Vec<(IpAddr, u16)> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for line in text.lines() {
        // pf may print the braces as written or split them into one rule per protocol.
        let is_server_line = line.contains("proto { tcp udp }") || line.contains("proto tcp") || line.contains("proto udp");
        // DHCP rules constrain the source port; the server rules do not.
        if !is_server_line || !line.trim_start().starts_with("pass") || line.contains(" user ") || line.contains("from any port") {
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
    match ensure_main().and_then(|()| load_anchor(&render(&next))) {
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

/// Off macOS there is no packet filter, so there is nothing to lift.
#[cfg(not(target_os = "macos"))]
pub fn flush() -> anyhow::Result<()> {
    Ok(())
}

/// The interface the kernel would use for the internet, once TUN has taken the default route. The
/// engine's own name is not needed here: the route says which interface carries the traffic.
#[cfg(target_os = "macos")]
pub fn current_tun(_engine_tun: &str) -> Option<String> {
    let out = std::process::Command::new("/sbin/route").args(["-n", "get", "1.1.1.1"]).output().ok()?;
    tun_interface(&String::from_utf8_lossy(&out.stdout))
}

/// Interface pf passes for the TUN device. Off macOS there is no packet filter, so there is no TUN to put in rules.
#[cfg(not(target_os = "macos"))]
pub fn current_tun(_engine_tun: &str) -> Option<String> {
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

    #[test]
    fn tailscale_is_off_by_default_and_session_only() {
        let session = engaged(Phase::Session { tun: "utun4".into() }, vec![]);
        assert!(!render(&session).contains("100.64.0.0/10"));
        let held = engaged(Phase::Held, vec![]).with_tailscale(true);
        assert!(!render(&held).contains("100.64.0.0/10"));
        let boot = engaged(Phase::Boot, vec![]).with_tailscale(true);
        assert!(!render(&boot).contains("100.64.0.0/10"));
    }

    #[test]
    fn tailscale_rules_stay_on_utun_and_keep_its_dns_blocked() {
        let e = engaged(Phase::Session { tun: "utun4".into() }, vec![]).with_tailscale(true);
        let r = render(&e);
        for line in r.lines().filter(|l| l.contains("100.64.0.0/10") || l.contains("fd7a:115c:a1e0::/48")) {
            assert!(line.contains(" on { utun0 "), "{line}");
            assert!(line.contains("from 100.64.0.0/10 to 100.64.0.0/10") || line.contains("from fd7a:115c:a1e0::/48 to fd7a:115c:a1e0::/48"), "{line}");
        }
        let dns = r.find("to 100.100.100.100 port 53").unwrap();
        assert!(dns < r.find("from 100.64.0.0/10").unwrap(), "the DNS block must come first");
        assert!(r.trim_end().ends_with("block drop quick all"));
        // A block line is never mistaken for a server when the rules are read back.
        let printed = "block drop out quick inet proto udp from any to 100.100.100.100 port = 53\n";
        assert!(servers_in_anchor(printed).is_empty());
        assert!(servers_in_anchor(&r).is_empty());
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
