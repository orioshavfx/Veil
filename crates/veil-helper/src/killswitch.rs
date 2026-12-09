//! Kill switch on macOS, enforced by the packet filter (pf) and not only by the engine.
//!
//! While a TUN session runs with the kill switch on, pf blocks every packet except:
//! loopback, DHCP, the VPN server itself and the TUN device. Unlike the engine's standby,
//! this keeps holding when the app or the helper dies: the rules stay until an explicit Stop.
//!
//! The rules are plain text built by [`render`]; only [`apply`] and [`flush`] touch the system.

use std::net::IpAddr;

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

/// The anchor's rules. `tun` is `None` before the TUN device exists: then only the VPN
/// server is reachable, so the engine can connect, and nothing else leaves the machine.
pub fn render(servers: &[(IpAddr, u16)], tun: Option<&str>) -> String {
    let mut r = String::from("# Veil kill switch (generated): block everything except the rules below.\n");
    r.push_str("pass quick on lo0 all\n");
    // DHCP renewals, so the network address does not expire while the switch is on.
    r.push_str("pass out quick proto udp from any port 68 to any port 67 keep state\n");
    r.push_str("pass in quick proto udp from any port 67 to any port 68 keep state\n");
    for (ip, port) in servers {
        let family = if ip.is_ipv4() { "inet" } else { "inet6" };
        r.push_str(&format!("pass out quick {family} proto {{ tcp udp }} to {ip} port {port} keep state\n"));
    }
    if let Some(tun) = tun {
        debug_assert!(valid_tun_name(tun));
        r.push_str(&format!("pass out quick on {tun} all keep state\n"));
        r.push_str(&format!("pass in quick on {tun} all keep state\n"));
    }
    r.push_str("block drop all\n");
    r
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

/// Replace the anchor's rules with `rules`, enabling pf and making sure the main ruleset
/// names the anchor. Open connections that the new rules do not allow are reset.
#[cfg(target_os = "macos")]
pub fn apply(rules: &str) -> anyhow::Result<()> {
    // Rules are applied only from the daemon, which runs as root.
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(STATE_DIR).context("create kill switch state dir")?;
    std::fs::set_permissions(STATE_DIR, std::fs::Permissions::from_mode(0o700))?;

    // pf must be on. Enabling an already enabled pf is not an error.
    if let Err(e) = pfctl(&["-e"]) {
        if !e.to_string().contains("already enabled") {
            return Err(e);
        }
    }

    // The main ruleset is the system's /etc/pf.conf plus our anchor reference, so Apple's
    // own anchors keep working.
    let base = std::fs::read_to_string("/etc/pf.conf").context("read /etc/pf.conf")?;
    let main = format!("{base}\nanchor \"{ANCHOR}\"\n");
    let main_path = format!("{STATE_DIR}/main.pf");
    write_root_file(&main_path, &main)?;
    pfctl(&["-f", &main_path])?;

    let anchor_path = format!("{STATE_DIR}/anchor.pf");
    write_root_file(&anchor_path, rules)?;
    pfctl(&["-a", ANCHOR, "-f", &anchor_path])?;
    // pf keeps existing states without re-checking the rules, so a direct connection opened
    // before the switch would otherwise keep working. Flushing the states drops it. The VPN
    // server connection is dropped too, and the engine opens a new one that the pass rule allows.
    pfctl(&["-F", "states"])?;
    Ok(())
}

/// Remove Veil's rules. Used only on an explicit Stop, never when the session dies.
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

/// Off macOS there is no packet filter, so there is no TUN to put in rules.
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

    #[test]
    fn blocks_everything_except_server_and_tun() {
        let r = render(&[(ip("203.0.113.7"), 443)], Some("utun4"));
        assert!(r.contains("pass out quick inet proto { tcp udp } to 203.0.113.7 port 443 keep state"));
        assert!(r.contains("pass out quick on utun4 all keep state"));
        assert!(r.contains("pass quick on lo0 all"));
        // The catch-all block must come last, so every pass rule above it wins.
        let block = r.find("block drop all").unwrap();
        assert!(block > r.find("pass out quick on utun4").unwrap());
        assert_eq!(r.matches("block drop all").count(), 1);
    }

    #[test]
    fn before_tun_only_the_server_is_reachable() {
        let r = render(&[(ip("2001:db8::1"), 1080)], None);
        assert!(r.contains("pass out quick inet6 proto { tcp udp } to 2001:db8::1 port 1080 keep state"));
        assert!(!r.contains("utun"));
        assert!(r.ends_with("block drop all\n"));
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
}
