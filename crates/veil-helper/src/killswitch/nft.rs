//! The nftables backend of the kill switch (Linux).
//!
//! The rules are one table, `inet veil`, replaced in a single `nft -f` transaction on each load (see
//! [`render_nft`]). Egress is filtered in `postrouting` and has no connection state: every packet is
//! judged by the rules in force, so a flow that an earlier phase allowed dies on its next packet.
//! Ingress blocks inbound traffic and accepts `ct state established,related`, so replies still pass.
//! The last rule of each chain is a counter and drop whose comment names the phase: a restarted helper
//! reads it back to adopt the phase the kernel holds.
//!
//! Rendering and parsing are pure and compile on every OS, so their tests run anywhere. Everything that
//! runs `nft` is Linux only.

use super::*;

/// The table Veil owns. Nothing else is written to it, and no other table is touched.
pub const TABLE: &str = "veil";

/// The first two lines of every load. `delete` removes the previous table in the same transaction as the
/// new definition, so the table is replaced in one step. The declaration comes first, so the delete
/// cannot fail when no table exists.
const HEADER: &str = "table inet veil\ndelete table inet veil\n";

/// The Off state: the same header with nothing after it. Removes the table, whether or not it exists.
pub const OFF_SCRIPT: &str = HEADER;

/// Where the `nft` binary may be, in order of preference.
pub const NFT_PATHS: [&str; 2] = ["/usr/sbin/nft", "/sbin/nft"];

/// True for a TUN name the rules may name: `veil` followed by one to four digits (the engine creates
/// `veil0`). Anything else gets no TUN rules at all, so no text from outside is spliced into the script.
pub fn valid_tun_name_nft(name: &str) -> bool {
    name.strip_prefix("veil").is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The script `apply` feeds to `nft -f`: the table for one block (see [`render_nft`]).
pub fn nft_script(e: &Engaged) -> String {
    render_nft(e)
}

/// The device Tailscale creates on Linux.
const TAILSCALE_DEVICE: &str = "tailscale0";

/// Always part of a session: traffic between two Tailscale addresses on Tailscale's own device, in the
/// direction `dir` (`oif` or `iif`). Its encrypted traffic needs no rule: it goes through the TUN like
/// everything else. An exit node stays closed, because the sites behind it are not Tailscale addresses.
fn tailscale(dir: &str, out: &mut String) {
    for (family, net) in [("ip", TAILSCALE_V4), ("ip6", TAILSCALE_V6)] {
        rule(out, &format!("{dir}name \"{TAILSCALE_DEVICE}\" {family} saddr {net} {family} daddr {net} accept"));
    }
}

/// The table for one block: the header that replaces the table, then the two chains. The phase decides
/// which lines are present; the common part is the same in every phase.
pub fn render_nft(e: &Engaged) -> String {
    let mut out = String::from(HEADER);
    out.push_str("table inet veil {\n");
    egress(e, &mut out);
    ingress(e, &mut out);
    out.push_str("}\n");
    out
}

/// One rule line, indented as the chain's rules are.
fn rule(out: &mut String, text: &str) {
    out.push_str("\t\t");
    out.push_str(text);
    out.push('\n');
}

/// `ip` or `ip6`, the family a rule for this address needs.
fn family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ip6" }
}

fn egress(e: &Engaged, out: &mut String) {
    out.push_str("\tchain egress {\n");
    out.push_str("\t\ttype filter hook postrouting priority 200; policy drop;\n");
    rule(out, "oifname \"lo\" accept");
    rule(out, "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept");
    if let Some(gw) = e.gateway {
        rule(out, &format!("ip daddr {gw} udp sport 68 udp dport 67 accept"));
    }
    rule(out, "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept");
    rule(out, "ip6 daddr { fe80::/10, ff00::/8 } accept");
    rule(out, "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept");
    for (ip, port) in &e.servers {
        rule(out, &format!("{} daddr {ip} meta l4proto {{ tcp, udp }} th dport {port} accept", family(*ip)));
    }
    match &e.phase {
        Phase::Boot => {}
        Phase::Session { tun } => {
            // First, so that not even root's traffic gets there.
            for (family, dns) in ["ip", "ip6"].iter().zip(TAILSCALE_DNS) {
                rule(out, &format!("{family} daddr {dns} meta l4proto {{ tcp, udp }} th dport 53 drop"));
            }
            tailscale("oif", out);
            if valid_tun_name_nft(tun) {
                rule(out, &format!("oifname \"{tun}\" accept"));
            }
            // Root's own sockets (the engine's direct traffic and direct DNS): see the design, section 4.
            rule(out, "meta skuid 0 meta l4proto { tcp, udp } accept");
        }
        Phase::Held => {
            rule(out, "meta skuid 0 meta l4proto { tcp, udp } th dport 53 accept");
            for ip in &e.github {
                rule(out, &format!("{} daddr {ip} meta skuid 0 tcp dport 443 accept", family(*ip)));
            }
        }
    }
    rule(out, &format!("counter drop comment \"veil:{}\"", e.phase.name()));
    out.push_str("\t}\n");
}

fn ingress(e: &Engaged, out: &mut String) {
    out.push_str("\tchain ingress {\n");
    out.push_str("\t\ttype filter hook input priority -10; policy drop;\n");
    rule(out, "iifname \"lo\" accept");
    rule(out, "ct state established,related accept");
    rule(out, "udp sport 67 udp dport 68 accept");
    rule(out, "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept");
    rule(out, "ip daddr 224.0.0.0/4 accept");
    rule(out, "ip6 saddr fe80::/10 accept");
    rule(out, "ip6 daddr ff00::/8 accept");
    rule(
        out,
        "icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
    );
    if let Phase::Session { tun } = &e.phase {
        tailscale("iif", out);
        if valid_tun_name_nft(tun) {
            rule(out, &format!("iifname \"{tun}\" accept"));
        }
    }
    rule(out, &format!("counter drop comment \"veil:{}\"", e.phase.name()));
    out.push_str("\t}\n");
}

/// The VPN server endpoints in the text of a table, as nft prints them:
/// `ip daddr A meta l4proto { tcp, udp } th dport P accept`. DHCP lines (`sport`) and root lines
/// (`skuid`) are skipped, as are lines that drop, and unusable addresses are refused as in [`usable_endpoints`].
pub fn servers_in_table(text: &str) -> Vec<(IpAddr, u16)> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for line in text.lines() {
        if line.contains("skuid") || line.contains("sport") || !line.trim_end().ends_with("accept") {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 || !matches!(toks[0], "ip" | "ip6") || toks[1] != "daddr" {
            continue;
        }
        let Ok(ip) = toks[2].parse::<IpAddr>() else { continue };
        let Some(i) = toks.windows(2).position(|w| w[0] == "th" && w[1] == "dport") else { continue };
        let Some(port) = toks.get(i + 2).and_then(|t| t.parse::<u16>().ok()) else { continue };
        if is_usable(ip) && !out.iter().any(|(o, p)| *o == ip && *p == port) {
            out.push((ip, port));
        }
    }
    out
}

/// The `nft` binary: the first of [`NFT_PATHS`] that exists, or the last one, which then fails to run.
#[cfg(target_os = "linux")]
fn nft_bin() -> &'static str {
    NFT_PATHS.iter().copied().find(|p| std::path::Path::new(p).exists()).unwrap_or(NFT_PATHS[1])
}

/// Runs `nft` with `args` and returns its stdout. A failure carries nft's own message.
#[cfg(target_os = "linux")]
fn run_nft(args: &[&str]) -> anyhow::Result<String> {
    let out = std::process::Command::new(nft_bin()).args(args).output().context("cannot run nft")?;
    if !out.status.success() {
        anyhow::bail!("nft {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Feeds `script` to `nft -f -`. nft applies the whole script or none of it.
#[cfg(target_os = "linux")]
fn feed_nft(script: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(nft_bin())
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run nft")?;
    // Written before waiting, then closed, so nft sees the end of the script.
    let written = child.stdin.take().map(|mut input| input.write_all(script.as_bytes()));
    let out = child.wait_with_output().context("nft did not finish")?;
    if !out.status.success() {
        anyhow::bail!("nft -f: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    if let Some(Err(e)) = written {
        return Err(e).context("cannot send the rules to nft");
    }
    Ok(())
}

/// The table as the kernel holds it. `--stateless` hides the counters, so the text only changes when
/// the rules do. An error when the table does not exist.
#[cfg(target_os = "linux")]
pub fn list_table() -> anyhow::Result<String> {
    run_nft(&["--stateless", "list", "table", "inet", TABLE])
}

/// Loads `next` as the table in one step, then reads the table back as the watchdog's reference. The
/// previous table stays in force until the load succeeds. nftables keeps no connection state that
/// would need flushing, so the state action has nothing to do here.
#[cfg(target_os = "linux")]
pub fn apply(token: Option<String>, mut next: Engaged, _action: &StateAction) -> Applied {
    if let Err(e) = feed_nft(&nft_script(&next)) {
        return Applied { token, rules: None, error: Some(e) };
    }
    match list_table() {
        Ok(loaded) => {
            next.loaded = loaded;
            Applied { token, rules: Some(next), error: None }
        }
        // The table is loaded: keep the rules, and let the watchdog compare them again.
        Err(e) => Applied { token, rules: Some(next), error: Some(e) },
    }
}

/// What is wrong with the table, read without changing anything: it is missing, or it differs from the
/// listing taken right after the last load (this also catches a `dormant` flag or deleted chains).
#[cfg(target_os = "linux")]
pub fn problems(block: &Engaged) -> anyhow::Result<Vec<&'static str>> {
    Ok(match list_table() {
        Err(_) => vec!["table missing"],
        Ok(text) if text != block.loaded => vec!["table changed"],
        Ok(_) => Vec::new(),
    })
}

/// Removes the table (Off), with the Off script.
#[cfg(target_os = "linux")]
pub fn flush() -> anyhow::Result<()> {
    feed_nft(OFF_SCRIPT)
}

/// The table as the kernel holds it now, empty when there is none.
#[cfg(target_os = "linux")]
pub fn kernel_anchor() -> String {
    list_table().unwrap_or_default()
}

/// The engine's TUN device, when `engine_tun` is a name the rules may use and the kernel has it as a TUN
/// (only TUN devices have a `tun_flags` file under sysfs).
#[cfg(target_os = "linux")]
pub fn current_tun(engine_tun: &str) -> Option<String> {
    let has_tun = valid_tun_name_nft(engine_tun)
        && std::path::Path::new("/sys/class/net").join(engine_tun).join("tun_flags").exists();
    has_tun.then(|| engine_tun.to_string())
}

/// The physical IPv4 gateway. The default route keeps its physical gateway under split routes, so this
/// is the gateway the DHCP rule needs.
#[cfg(target_os = "linux")]
pub fn current_gateway() -> Option<Ipv4Addr> {
    match veil_sysproxy::default_gateway().ok()? {
        IpAddr::V4(gw) => Some(gw),
        IpAddr::V6(_) => None,
    }
}

/// Releases the reference for a block. nftables takes none, so there is nothing to release.
#[cfg(target_os = "linux")]
pub fn release(_token: String) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn engaged(phase: Phase, servers: Vec<(IpAddr, u16)>) -> Engaged {
        Engaged::new(phase, servers, None, Vec::new())
    }

    /// Joins rows into the text a rendering must equal, one row per line.
    fn rows(lines: &[&str]) -> String {
        lines.iter().map(|l| format!("{l}\n")).collect()
    }

    const V4: &str = "203.0.113.7";
    const V6: &str = "2001:db8::7";

    #[test]
    fn session_with_gateway_and_both_families_matches_the_golden_text() {
        let e = Engaged::new(
            Phase::Session { tun: "veil0".into() },
            vec![(ip(V4), 443), (ip(V6), 443)],
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Vec::new(),
        );
        let golden = rows(&[
            "table inet veil",
            "delete table inet veil",
            "table inet veil {",
            "\tchain egress {",
            "\t\ttype filter hook postrouting priority 200; policy drop;",
            "\t\toifname \"lo\" accept",
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
            "\t\tip daddr 192.168.1.1 udp sport 68 udp dport 67 accept",
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } accept",
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
            "\t\tip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept",
            "\t\tip6 daddr 2001:db8::7 meta l4proto { tcp, udp } th dport 443 accept",
            "\t\tip daddr 100.100.100.100 meta l4proto { tcp, udp } th dport 53 drop",
            "\t\tip6 daddr fd7a:115c:a1e0::53 meta l4proto { tcp, udp } th dport 53 drop",
            "\t\toifname \"tailscale0\" ip saddr 100.64.0.0/10 ip daddr 100.64.0.0/10 accept",
            "\t\toifname \"tailscale0\" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd7a:115c:a1e0::/48 accept",
            "\t\toifname \"veil0\" accept",
            "\t\tmeta skuid 0 meta l4proto { tcp, udp } accept",
            "\t\tcounter drop comment \"veil:session\"",
            "\t}",
            "\tchain ingress {",
            "\t\ttype filter hook input priority -10; policy drop;",
            "\t\tiifname \"lo\" accept",
            "\t\tct state established,related accept",
            "\t\tudp sport 67 udp dport 68 accept",
            "\t\tip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
            "\t\tip daddr 224.0.0.0/4 accept",
            "\t\tip6 saddr fe80::/10 accept",
            "\t\tip6 daddr ff00::/8 accept",
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
            "\t\tiifname \"tailscale0\" ip saddr 100.64.0.0/10 ip daddr 100.64.0.0/10 accept",
            "\t\tiifname \"tailscale0\" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd7a:115c:a1e0::/48 accept",
            "\t\tiifname \"veil0\" accept",
            "\t\tcounter drop comment \"veil:session\"",
            "\t}",
            "}",
        ]);
        assert_eq!(render_nft(&e), golden);
    }

    #[test]
    fn session_without_gateway_has_one_v4_server_and_no_dhcp_unicast_line() {
        let e = engaged(Phase::Session { tun: "veil1".into() }, vec![(ip(V4), 443)]);
        let golden = rows(&[
            "table inet veil",
            "delete table inet veil",
            "table inet veil {",
            "\tchain egress {",
            "\t\ttype filter hook postrouting priority 200; policy drop;",
            "\t\toifname \"lo\" accept",
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } accept",
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
            "\t\tip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept",
            "\t\tip daddr 100.100.100.100 meta l4proto { tcp, udp } th dport 53 drop",
            "\t\tip6 daddr fd7a:115c:a1e0::53 meta l4proto { tcp, udp } th dport 53 drop",
            "\t\toifname \"tailscale0\" ip saddr 100.64.0.0/10 ip daddr 100.64.0.0/10 accept",
            "\t\toifname \"tailscale0\" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd7a:115c:a1e0::/48 accept",
            "\t\toifname \"veil1\" accept",
            "\t\tmeta skuid 0 meta l4proto { tcp, udp } accept",
            "\t\tcounter drop comment \"veil:session\"",
            "\t}",
            "\tchain ingress {",
            "\t\ttype filter hook input priority -10; policy drop;",
            "\t\tiifname \"lo\" accept",
            "\t\tct state established,related accept",
            "\t\tudp sport 67 udp dport 68 accept",
            "\t\tip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
            "\t\tip daddr 224.0.0.0/4 accept",
            "\t\tip6 saddr fe80::/10 accept",
            "\t\tip6 daddr ff00::/8 accept",
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
            "\t\tiifname \"tailscale0\" ip saddr 100.64.0.0/10 ip daddr 100.64.0.0/10 accept",
            "\t\tiifname \"tailscale0\" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd7a:115c:a1e0::/48 accept",
            "\t\tiifname \"veil1\" accept",
            "\t\tcounter drop comment \"veil:session\"",
            "\t}",
            "}",
        ]);
        assert_eq!(render_nft(&e), golden);
    }

    #[test]
    fn held_with_github_lines_matches_the_golden_text() {
        let e = Engaged::new(Phase::Held, vec![(ip(V4), 443)], None, vec![ip("140.82.112.3"), ip("2606:50c0::1")]);
        let golden = rows(&[
            "table inet veil",
            "delete table inet veil",
            "table inet veil {",
            "\tchain egress {",
            "\t\ttype filter hook postrouting priority 200; policy drop;",
            "\t\toifname \"lo\" accept",
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } accept",
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
            "\t\tip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept",
            "\t\tmeta skuid 0 meta l4proto { tcp, udp } th dport 53 accept",
            "\t\tip daddr 140.82.112.3 meta skuid 0 tcp dport 443 accept",
            "\t\tip6 daddr 2606:50c0::1 meta skuid 0 tcp dport 443 accept",
            "\t\tcounter drop comment \"veil:held\"",
            "\t}",
            "\tchain ingress {",
            "\t\ttype filter hook input priority -10; policy drop;",
            "\t\tiifname \"lo\" accept",
            "\t\tct state established,related accept",
            "\t\tudp sport 67 udp dport 68 accept",
            "\t\tip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
            "\t\tip daddr 224.0.0.0/4 accept",
            "\t\tip6 saddr fe80::/10 accept",
            "\t\tip6 daddr ff00::/8 accept",
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
            "\t\tcounter drop comment \"veil:held\"",
            "\t}",
            "}",
        ]);
        assert_eq!(render_nft(&e), golden);
    }

    #[test]
    fn held_without_github_has_only_root_dns() {
        let e = Engaged::new(Phase::Held, vec![(ip(V6), 443)], Some(Ipv4Addr::new(10, 0, 0, 1)), Vec::new());
        let golden = rows(&[
            "table inet veil",
            "delete table inet veil",
            "table inet veil {",
            "\tchain egress {",
            "\t\ttype filter hook postrouting priority 200; policy drop;",
            "\t\toifname \"lo\" accept",
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
            "\t\tip daddr 10.0.0.1 udp sport 68 udp dport 67 accept",
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } accept",
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
            "\t\tip6 daddr 2001:db8::7 meta l4proto { tcp, udp } th dport 443 accept",
            "\t\tmeta skuid 0 meta l4proto { tcp, udp } th dport 53 accept",
            "\t\tcounter drop comment \"veil:held\"",
            "\t}",
            "\tchain ingress {",
            "\t\ttype filter hook input priority -10; policy drop;",
            "\t\tiifname \"lo\" accept",
            "\t\tct state established,related accept",
            "\t\tudp sport 67 udp dport 68 accept",
            "\t\tip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
            "\t\tip daddr 224.0.0.0/4 accept",
            "\t\tip6 saddr fe80::/10 accept",
            "\t\tip6 daddr ff00::/8 accept",
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
            "\t\tcounter drop comment \"veil:held\"",
            "\t}",
            "}",
        ]);
        assert_eq!(render_nft(&e), golden);
    }

    #[test]
    fn boot_with_servers_matches_the_golden_text() {
        let e = Engaged::new(Phase::Boot, vec![(ip(V4), 443)], Some(Ipv4Addr::new(192, 168, 1, 1)), Vec::new());
        let golden = rows(&[
            "table inet veil",
            "delete table inet veil",
            "table inet veil {",
            "\tchain egress {",
            "\t\ttype filter hook postrouting priority 200; policy drop;",
            "\t\toifname \"lo\" accept",
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
            "\t\tip daddr 192.168.1.1 udp sport 68 udp dport 67 accept",
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } accept",
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
            "\t\tip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept",
            "\t\tcounter drop comment \"veil:boot\"",
            "\t}",
            "\tchain ingress {",
            "\t\ttype filter hook input priority -10; policy drop;",
            "\t\tiifname \"lo\" accept",
            "\t\tct state established,related accept",
            "\t\tudp sport 67 udp dport 68 accept",
            "\t\tip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
            "\t\tip daddr 224.0.0.0/4 accept",
            "\t\tip6 saddr fe80::/10 accept",
            "\t\tip6 daddr ff00::/8 accept",
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
            "\t\tcounter drop comment \"veil:boot\"",
            "\t}",
            "}",
        ]);
        assert_eq!(render_nft(&e), golden);
    }

    #[test]
    fn boot_from_a_corrupt_cache_has_no_server_lines() {
        // Boot([]): the full block except loopback, the local network, multicast, ND and DHCP.
        let e = engaged(Phase::Boot, Vec::new());
        let golden = rows(&[
            "table inet veil",
            "delete table inet veil",
            "table inet veil {",
            "\tchain egress {",
            "\t\ttype filter hook postrouting priority 200; policy drop;",
            "\t\toifname \"lo\" accept",
            "\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
            "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } accept",
            "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
            "\t\tcounter drop comment \"veil:boot\"",
            "\t}",
            "\tchain ingress {",
            "\t\ttype filter hook input priority -10; policy drop;",
            "\t\tiifname \"lo\" accept",
            "\t\tct state established,related accept",
            "\t\tudp sport 67 udp dport 68 accept",
            "\t\tip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept",
            "\t\tip daddr 224.0.0.0/4 accept",
            "\t\tip6 saddr fe80::/10 accept",
            "\t\tip6 daddr ff00::/8 accept",
            "\t\ticmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept",
            "\t\tcounter drop comment \"veil:boot\"",
            "\t}",
            "}",
        ]);
        assert_eq!(render_nft(&e), golden);
    }

    fn all_phases() -> Vec<Engaged> {
        let gw = Some(Ipv4Addr::new(192, 168, 1, 1));
        let gh = vec![ip("140.82.112.3"), ip("2606:50c0::1")];
        vec![
            Engaged::new(Phase::Boot, vec![(ip(V6), 1080)], gw, Vec::new()),
            Engaged::new(Phase::Held, vec![(ip(V6), 1080)], gw, gh),
            Engaged::new(Phase::Session { tun: "veil0".into() }, vec![(ip(V6), 1080)], gw, Vec::new()),
        ]
    }

    #[test]
    fn every_phase_has_the_header_policy_marker_and_common_lines() {
        for e in all_phases() {
            let r = render_nft(&e);
            let phase = e.phase.name();
            assert!(r.starts_with("table inet veil\ndelete table inet veil\ntable inet veil {\n"), "{r}");
            assert!(r.ends_with("}\n"));
            assert_eq!(r.matches("policy drop;").count(), 2, "{r}");
            // The last rule of each chain is the counter and drop that names the phase.
            let last = format!("\t\tcounter drop comment \"veil:{phase}\"\n\t}}\n");
            assert_eq!(r.matches(&last).count(), 2, "{r}");
            // No connection state in egress: the egress chain is everything before the ingress chain.
            let (egress, ingress) = r.split_once("\tchain ingress {").unwrap();
            assert!(!egress.contains("ct state"), "{egress}");
            assert!(ingress.contains("ct state established,related accept"));
            // Common lines in every phase.
            assert!(egress.contains("\t\toifname \"lo\" accept\n"));
            assert!(egress.contains("\t\tip daddr 255.255.255.255 udp sport 68 udp dport 67 accept\n"));
            assert!(egress.contains(
                "\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } accept\n"
            ));
            assert!(egress.contains("\t\tip6 daddr { fe80::/10, ff00::/8 } accept\n"));
            assert!(egress.contains("hoplimit 255 accept\n"), "{egress}");
            assert!(ingress.contains("\t\tiifname \"lo\" accept\n"));
            assert!(ingress.contains("\t\tudp sport 67 udp dport 68 accept\n"));
        }
    }

    #[test]
    fn root_pass_and_tun_only_in_session() {
        let phases = all_phases();
        let (boot, held, session) = (&phases[0], &phases[1], &phases[2]);
        let sess = render_nft(session);
        assert!(sess.contains("\t\tmeta skuid 0 meta l4proto { tcp, udp } accept\n"));
        assert!(sess.contains("\t\toifname \"veil0\" accept\n"));
        assert!(sess.contains("\t\tiifname \"veil0\" accept\n"));
        for e in [boot, held] {
            let r = render_nft(e);
            assert!(!r.contains("skuid 0 meta l4proto { tcp, udp } accept"), "{r}");
            assert!(!r.contains("veil0"), "{r}");
        }
    }

    #[test]
    fn dns_and_github_only_in_held() {
        let phases = all_phases();
        let (boot, held, session) = (&phases[0], &phases[1], &phases[2]);
        let h = render_nft(held);
        assert!(h.contains("meta skuid 0 meta l4proto { tcp, udp } th dport 53 accept\n"));
        assert!(h.contains("ip6 daddr 2606:50c0::1 meta skuid 0 tcp dport 443 accept\n"));
        assert!(h.contains("ip daddr 140.82.112.3 meta skuid 0 tcp dport 443 accept\n"));
        for e in [boot, session] {
            let r = render_nft(e);
            assert!(!r.contains("th dport 53 accept"), "{r}");
            assert!(!r.contains("skuid 0 tcp dport 443"), "{r}");
        }
    }

    #[test]
    fn tailscale_is_allowed_in_a_session_only_on_its_device_and_without_its_dns() {
        for e in all_phases() {
            let r = render_nft(&e);
            let lines: Vec<&str> = r.lines().filter(|l| l.contains("100.64.0.0/10") || l.contains("fd7a:")).collect();
            if !matches!(e.phase, Phase::Session { .. }) {
                assert!(lines.is_empty(), "{r}");
                continue;
            }
            assert_eq!(lines.len(), 5, "{r}");
            for l in lines.iter().filter(|l| l.ends_with("accept")) {
                assert!(l.contains("ifname \"tailscale0\" ") && l.contains(" saddr ") && l.contains(" daddr "), "{l}");
            }
            // The DNS block comes before everything that could let it through.
            let dns = r.find("ip daddr 100.100.100.100 meta l4proto { tcp, udp } th dport 53 drop").unwrap();
            assert!(dns < r.find("100.64.0.0/10").unwrap() && dns < r.find("skuid 0").unwrap());
            // And is never read back as a server.
            assert_eq!(servers_in_table(&r), vec![(ip(V6), 1080)]);
        }
    }

    #[test]
    fn boot_has_no_root_rule_at_all() {
        for e in all_phases() {
            if e.phase == Phase::Boot {
                assert!(!render_nft(&e).contains("skuid"), "{:?}", e.phase);
            }
        }
    }

    #[test]
    fn a_malicious_tun_name_renders_no_tun_lines() {
        for name in ["veil0\" accept\n\t\tpass", "tun0", "veil", "veil12345", "veil0;", "utun4"] {
            let r = render_nft(&engaged(Phase::Session { tun: name.into() }, vec![(ip(V4), 443)]));
            // Only the loopback and Tailscale rules name an interface: no TUN line of any kind.
            assert_eq!(r.matches("oifname").count(), 3, "{name}: {r}");
            assert_eq!(r.matches("iifname").count(), 3, "{name}: {r}");
            assert!(!r.contains("pass"), "{name}: {r}");
        }
    }

    #[test]
    fn tun_names_must_be_veil_and_one_to_four_digits() {
        assert!(valid_tun_name_nft("veil0"));
        assert!(valid_tun_name_nft("veil1234"));
        assert!(!valid_tun_name_nft("veil"));
        assert!(!valid_tun_name_nft("veil12345"));
        assert!(!valid_tun_name_nft("veilx"));
        assert!(!valid_tun_name_nft("tun0"));
        assert!(!valid_tun_name_nft("veil0\" accept"));
    }

    /// nft's printed form of a session table, read back with `--stateless` (captured from nft 1.0.9).
    const PRINTED: &str = r#"table inet veil {
	chain egress {
		type filter hook postrouting priority 200; policy drop;
		oifname "lo" accept
		ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
		ip daddr 192.168.1.1 udp sport 68 udp dport 67 accept
		ip daddr { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } accept
		ip6 daddr { fe80::/10, ff00::/8 } accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
		ip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept
		ip6 daddr 2001:db8::7 meta l4proto { tcp, udp } th dport 443 accept
		ip daddr 100.100.100.100 meta l4proto { tcp, udp } th dport 53 drop
		ip6 daddr fd7a:115c:a1e0::53 meta l4proto { tcp, udp } th dport 53 drop
		oifname "tailscale0" ip saddr 100.64.0.0/10 ip daddr 100.64.0.0/10 accept
		oifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd7a:115c:a1e0::/48 accept
		oifname "veil0" accept
		meta skuid 0 meta l4proto { tcp, udp } accept
		counter drop comment "veil:session"
	}

	chain ingress {
		type filter hook input priority filter - 10; policy drop;
		iifname "lo" accept
		ct state established,related accept
		udp sport 67 udp dport 68 accept
		ip saddr { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } accept
		ip daddr 224.0.0.0/4 accept
		ip6 saddr fe80::/10 accept
		ip6 daddr ff00::/8 accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept
		iifname "tailscale0" ip saddr 100.64.0.0/10 ip daddr 100.64.0.0/10 accept
		iifname "tailscale0" ip6 saddr fd7a:115c:a1e0::/48 ip6 daddr fd7a:115c:a1e0::/48 accept
		iifname "veil0" accept
		counter drop comment "veil:session"
	}
}
"#;

    /// The same for a boot table.
    const PRINTED_BOOT: &str = r#"table inet veil {
	chain egress {
		type filter hook postrouting priority 200; policy drop;
		oifname "lo" accept
		ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept
		ip daddr 192.168.1.1 udp sport 68 udp dport 67 accept
		ip daddr { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } accept
		ip6 daddr { fe80::/10, ff00::/8 } accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
		ip daddr 203.0.113.7 meta l4proto { tcp, udp } th dport 443 accept
		counter drop comment "veil:boot"
	}

	chain ingress {
		type filter hook input priority filter - 10; policy drop;
		iifname "lo" accept
		ct state established,related accept
		udp sport 67 udp dport 68 accept
		ip saddr { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } accept
		ip daddr 224.0.0.0/4 accept
		ip6 saddr fe80::/10 accept
		ip6 daddr ff00::/8 accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } ip6 hoplimit 255 accept
		counter drop comment "veil:boot"
	}
}
"#;

    #[test]
    fn servers_are_read_back_from_the_printed_form() {
        assert_eq!(servers_in_table(PRINTED), vec![(ip(V4), 443), (ip(V6), 443)]);
        // The root rules and DHCP lines name no server and are skipped.
        assert!(servers_in_table("\t\tmeta skuid 0 meta l4proto { tcp, udp } th dport 53 accept\n").is_empty());
        assert!(servers_in_table("\t\tip daddr 192.168.1.1 udp sport 68 udp dport 67 accept\n").is_empty());
        // Fake TUN-resolver addresses are refused, as everywhere else.
        assert!(servers_in_table("\t\tip daddr 198.18.0.2 meta l4proto { tcp, udp } th dport 443 accept\n").is_empty());
    }

    #[test]
    fn the_printed_marker_tells_boot_from_held_and_session() {
        assert_eq!(adopted_phase(PRINTED_BOOT), Phase::Boot);
        assert_eq!(adopted_phase(PRINTED), Phase::Held);
        assert_eq!(servers_in_table(PRINTED_BOOT), vec![(ip(V4), 443)]);
    }

    #[test]
    fn a_rendered_table_reads_back_its_servers() {
        let e = engaged(Phase::Session { tun: "veil0".into() }, vec![(ip(V4), 443), (ip(V6), 8443)]);
        assert_eq!(servers_in_table(&render_nft(&e)), vec![(ip(V4), 443), (ip(V6), 8443)]);
    }

    #[test]
    fn the_off_script_removes_the_table() {
        assert_eq!(OFF_SCRIPT, "table inet veil\ndelete table inet veil\n");
        assert_eq!(TABLE, "veil");
    }
}
