//! Linux: desktop system proxy (GNOME / KDE), TUN routes via `ip`, and DNS via
//! `systemd-resolved` (`resolvectl`) with a `/etc/resolv.conf` fallback.

use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::TunRoutes;

pub const BYPASS: &[&str] = &[
    "localhost",
    "127.0.0.0/8",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "*.local",
];

const RESOLV_CONF: &str = "/etc/resolv.conf";
const SYSTEMD_UPSTREAM_RESOLV: &str = "/run/systemd/resolve/resolv.conf";

/// Name of the active TUN interface set by [`add_tun_routes`], used for per-link
/// `systemd-resolved` DNS configuration.
static TUN_IFACE: Mutex<Option<String>> = Mutex::new(None);

/// Writes a backup atomically (temp file with `O_CREAT | O_EXCL` + mode 0600, fsync, rename).
/// On POSIX, `create_new(true)` (`O_CREAT | O_EXCL`) refuses to follow symlinks.
fn write_backup(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::from(e).context(format!("cannot remove {}", tmp.display()))),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    let res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("cannot run {cmd}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let msg = if err.trim().is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            err.trim().to_string()
        };
        bail!("{cmd} {} failed: {msg}", args.join(" "));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---- Desktop system proxy (GNOME / KDE) -------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
enum ProxyBackup {
    Gnome {
        mode: String,
        http_host: String,
        http_port: String,
        https_host: String,
        https_port: String,
        socks_host: String,
        socks_port: String,
        ignore_hosts: String,
    },
    Kde {
        tool_version: u8,
        proxy_type: String,
        http_proxy: String,
        https_proxy: String,
        socks_proxy: String,
        no_proxy_for: String,
    },
}

fn gsettings_get(schema: &str, key: &str) -> Result<String> {
    Ok(run("gsettings", &["get", schema, key])?.trim().to_string())
}

fn gsettings_set(schema: &str, key: &str, value: &str) -> Result<()> {
    run("gsettings", &["set", schema, key, value]).map(drop)
}

fn gvariant_string_list(items: &[&str]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect();
    format!("[{}]", inner.join(", "))
}

fn gnome_available() -> bool {
    gsettings_get("org.gnome.system.proxy", "mode").is_ok()
}

fn kde_tool_version() -> Option<u8> {
    for (ver, tool) in [(6u8, "kwriteconfig6"), (5u8, "kwriteconfig5")] {
        if Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()) {
            return Some(ver);
        }
    }
    None
}

fn is_kde_desktop() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|v| v.to_ascii_uppercase().contains("KDE"))
}

fn kread(ver: u8, key: &str) -> String {
    let tool = if ver == 6 { "kreadconfig6" } else { "kreadconfig5" };
    run(tool, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key])
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn kwrite(ver: u8, key: &str, value: &str) -> Result<()> {
    let tool = if ver == 6 { "kwriteconfig6" } else { "kwriteconfig5" };
    if value.is_empty() {
        run(tool, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, "--delete"]).map(drop)
    } else {
        run(tool, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, value]).map(drop)
    }
}

fn notify_kde_proxy_changed() {
    let _ = Command::new("dbus-send")
        .args([
            "--type=signal",
            "/KIO/Scheduler",
            "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
            "string:",
        ])
        .output();
}

fn read_gnome_backup() -> Result<ProxyBackup> {
    Ok(ProxyBackup::Gnome {
        mode: gsettings_get("org.gnome.system.proxy", "mode")?,
        http_host: gsettings_get("org.gnome.system.proxy.http", "host")?,
        http_port: gsettings_get("org.gnome.system.proxy.http", "port")?,
        https_host: gsettings_get("org.gnome.system.proxy.https", "host")?,
        https_port: gsettings_get("org.gnome.system.proxy.https", "port")?,
        socks_host: gsettings_get("org.gnome.system.proxy.socks", "host")?,
        socks_port: gsettings_get("org.gnome.system.proxy.socks", "port")?,
        ignore_hosts: gsettings_get("org.gnome.system.proxy", "ignore-hosts")?,
    })
}

fn read_kde_backup(ver: u8) -> ProxyBackup {
    ProxyBackup::Kde {
        tool_version: ver,
        proxy_type: kread(ver, "ProxyType"),
        http_proxy: kread(ver, "httpProxy"),
        https_proxy: kread(ver, "httpsProxy"),
        socks_proxy: kread(ver, "socksProxy"),
        no_proxy_for: kread(ver, "NoProxyFor"),
    }
}

/// Active primary interface name (mirrors macOS `primary_service` for examples).
pub fn primary_service() -> Option<String> {
    default_interface().ok()
}

/// Enables the desktop system proxy on GNOME (or derivatives) or KDE Plasma.
/// Keeps any existing backup so original settings are restored after a crash.
pub fn enable(host: &str, port: u16, backup_path: &Path) -> Result<()> {
    let kde_ver = kde_tool_version();
    let use_kde = is_kde_desktop() && kde_ver.is_some();
    let use_gnome = !use_kde && gnome_available();

    if use_gnome {
        if !backup_path.exists() {
            let backup = read_gnome_backup()?;
            write_backup(backup_path, &serde_json::to_vec_pretty(&backup)?).context("cannot write proxy backup")?;
        }
        let quoted_host = format!("'{}'", host.replace('\\', "\\\\").replace('\'', "\\'"));
        let port_str = port.to_string();
        gsettings_set("org.gnome.system.proxy.http", "host", &quoted_host)?;
        gsettings_set("org.gnome.system.proxy.http", "port", &port_str)?;
        gsettings_set("org.gnome.system.proxy.https", "host", &quoted_host)?;
        gsettings_set("org.gnome.system.proxy.https", "port", &port_str)?;
        gsettings_set("org.gnome.system.proxy.socks", "host", &quoted_host)?;
        gsettings_set("org.gnome.system.proxy.socks", "port", &port_str)?;
        gsettings_set("org.gnome.system.proxy", "ignore-hosts", &gvariant_string_list(BYPASS))?;
        gsettings_set("org.gnome.system.proxy", "mode", "'manual'")?;
        tracing::info!("GNOME system proxy set to {host}:{port}");
        return Ok(());
    }

    if let Some(ver) = kde_ver {
        if !backup_path.exists() {
            let backup = read_kde_backup(ver);
            write_backup(backup_path, &serde_json::to_vec_pretty(&backup)?).context("cannot write proxy backup")?;
        }
        kwrite(ver, "ProxyType", "1")?;
        kwrite(ver, "httpProxy", &format!("http://{host} {port}"))?;
        kwrite(ver, "httpsProxy", &format!("http://{host} {port}"))?;
        kwrite(ver, "socksProxy", &format!("socks://{host} {port}"))?;
        kwrite(ver, "NoProxyFor", &BYPASS.join(","))?;
        notify_kde_proxy_changed();
        tracing::info!("KDE system proxy set to {host}:{port}");
        return Ok(());
    }

    bail!(
        "desktop system proxy is only supported on GNOME (gsettings) and KDE (kwriteconfig); \
         switch to TUN mode or configure HTTP_PROXY/ALL_PROXY=socks5://{host}:{port}"
    )
}

/// Restores desktop proxy settings from `backup_path` and deletes the backup.
pub fn restore(backup_path: &Path) -> Result<bool> {
    let data = match std::fs::read(backup_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let backup: ProxyBackup = serde_json::from_slice(&data).context("corrupt proxy backup")?;
    match backup {
        ProxyBackup::Gnome {
            mode,
            http_host,
            http_port,
            https_host,
            https_port,
            socks_host,
            socks_port,
            ignore_hosts,
        } => {
            gsettings_set("org.gnome.system.proxy", "mode", &mode)?;
            gsettings_set("org.gnome.system.proxy.http", "host", &http_host)?;
            gsettings_set("org.gnome.system.proxy.http", "port", &http_port)?;
            gsettings_set("org.gnome.system.proxy.https", "host", &https_host)?;
            gsettings_set("org.gnome.system.proxy.https", "port", &https_port)?;
            gsettings_set("org.gnome.system.proxy.socks", "host", &socks_host)?;
            gsettings_set("org.gnome.system.proxy.socks", "port", &socks_port)?;
            gsettings_set("org.gnome.system.proxy", "ignore-hosts", &ignore_hosts)?;
        }
        ProxyBackup::Kde {
            tool_version,
            proxy_type,
            http_proxy,
            https_proxy,
            socks_proxy,
            no_proxy_for,
        } => {
            let pt = if proxy_type.is_empty() { "0" } else { &proxy_type };
            kwrite(tool_version, "ProxyType", pt)?;
            kwrite(tool_version, "httpProxy", &http_proxy)?;
            kwrite(tool_version, "httpsProxy", &https_proxy)?;
            kwrite(tool_version, "socksProxy", &socks_proxy)?;
            kwrite(tool_version, "NoProxyFor", &no_proxy_for)?;
            notify_kde_proxy_changed();
        }
    }
    std::fs::remove_file(backup_path)?;
    Ok(true)
}

// ---- Routing helpers (`iproute2`) -------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultRoute {
    dev: String,
    via: Option<IpAddr>,
    metric: u32,
}

fn parse_default_routes(out: &str) -> Vec<DefaultRoute> {
    let mut routes = Vec::new();
    for line in out.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() != Some(&"default") {
            continue;
        }
        let mut dev = None;
        let mut via = None;
        let mut metric = 0u32;
        let mut i = 1;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "dev" => {
                    dev = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                "via" => {
                    via = tokens[i + 1].parse().ok();
                    i += 2;
                }
                "metric" => {
                    metric = tokens[i + 1].parse().unwrap_or(0);
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let Some(dev) = dev {
            routes.push(DefaultRoute { dev, via, metric });
        }
    }
    routes
}

fn best_default(routes: &[DefaultRoute]) -> Option<&DefaultRoute> {
    routes.iter().min_by_key(|r| (r.via.is_none(), r.metric))
}

/// Physical interface carrying the current IPv4 default route, e.g. `eth0` or `wlan0`.
pub fn default_interface() -> Result<String> {
    let out = run("ip", &["-4", "route", "show", "default"])?;
    let routes = parse_default_routes(&out);
    best_default(&routes)
        .map(|r| r.dev.clone())
        .context("no default route (offline?)")
}

/// Gateway of the current IPv4 default route.
pub fn default_gateway() -> Result<IpAddr> {
    let out = run("ip", &["-4", "route", "show", "default"])?;
    let routes = parse_default_routes(&out);
    best_default(&routes)
        .and_then(|r| r.via)
        .context("default route has no gateway")
}

fn parse_foreign_split_routes(out: &str, own_iface: &str) -> Vec<String> {
    let mut ifaces = Vec::new();
    for line in out.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(&dst) = tokens.first() else { continue };
        if dst != "0.0.0.0/1" && dst != "128.0.0.0/1" {
            continue;
        }
        if let Some(pos) = tokens.iter().position(|&t| t == "dev")
            && let Some(&dev) = tokens.get(pos + 1)
            && dev != own_iface
            && !ifaces.iter().any(|x| x == dev)
        {
            ifaces.push(dev.to_string());
        }
    }
    ifaces
}

/// Adds split routes sending traffic into `iface`; idempotent via `ip route replace`.
pub fn add_tun_routes(iface: &str, routes: TunRoutes) -> Result<()> {
    let ours = routes.v4();
    if !ours.is_empty() {
        let table = run("ip", &["-4", "route", "show"])?;
        let foreign = parse_foreign_split_routes(&table, iface);
        if !foreign.is_empty() {
            bail!("another VPN is active ({}): turn it off before enabling TUN mode", foreign.join(", "));
        }
    }
    for net in ours {
        run("ip", &["-4", "route", "replace", net, "dev", iface])?;
    }
    if routes == TunRoutes::All {
        for net in ["::/1", "8000::/1"] {
            if let Err(e) = run("ip", &["-6", "route", "replace", net, "dev", iface]) {
                tracing::warn!("{e:#}");
            }
        }
    }
    *TUN_IFACE.lock().unwrap_or_else(|e| e.into_inner()) = Some(iface.to_string());
    Ok(())
}

/// Best-effort removal of TUN split routes (routes also vanish when the device closes).
pub fn remove_tun_routes(iface: &str) {
    for net in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = run("ip", &["-4", "route", "del", net, "dev", iface]);
    }
    for net in ["::/1", "8000::/1"] {
        let _ = run("ip", &["-6", "route", "del", net, "dev", iface]);
    }
    let mut guard = TUN_IFACE.lock().unwrap_or_else(|e| e.into_inner());
    if guard.as_deref() == Some(iface) {
        *guard = None;
    }
}

/// Linux routes sockets bound with `SO_BINDTODEVICE` via the physical interface's existing
/// default route in the main table, so no extra scoped default route is needed.
pub fn add_scoped_default(_phys: &str, _gateway: IpAddr) -> bool {
    false
}

pub fn remove_scoped_default(_phys: &str) {}

/// The routing protocol number that marks our host routes. It names no known routing daemon.
const ROUTE_PROTO: &str = "118";

/// Host route to the proxy server through the physical gateway.
pub fn add_host_route(ip: IpAddr, gateway: IpAddr) -> bool {
    let (net, via) = (format!("{ip}/32"), gateway.to_string());
    ip.is_ipv4() && run("ip", &["-4", "route", "replace", &net, "via", &via, "proto", ROUTE_PROTO]).is_ok()
}

/// Removes the host routes of a run that died. Unlike the split routes they do not vanish with the TUN, and
/// on another network they would lead to a gateway that is not there.
pub fn cleanup_orphan_host_routes() {
    let _ = run("ip", &["-4", "route", "flush", "proto", ROUTE_PROTO]);
}

pub fn remove_host_route(ip: IpAddr) {
    if ip.is_ipv4() {
        let _ = run("ip", &["-4", "route", "del", &format!("{ip}/32")]);
    }
}

// ---- DNS helpers (`systemd-resolved` and `/etc/resolv.conf`) ----------------

fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(raw) = parts.next()
            && let Ok(ip) = raw.split('%').next().unwrap_or("").parse::<IpAddr>()
            && !servers.contains(&ip)
        {
            servers.push(ip);
        }
    }
    servers
}

fn parse_resolvectl_dns(out: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in out.lines() {
        let after_colon = line.split_once(':').map_or(line, |(_, rhs)| rhs);
        for tok in after_colon.split_whitespace() {
            let clean = tok.split('#').next().unwrap_or("").split('%').next().unwrap_or("");
            if let Ok(ip) = clean.parse::<IpAddr>()
                && !servers.contains(&ip)
            {
                servers.push(ip);
            }
        }
    }
    servers
}

/// System DNS servers reachable over the physical network.
pub fn system_dns() -> Result<Vec<IpAddr>> {
    if let Ok(iface) = default_interface()
        && let Ok(out) = run("resolvectl", &["dns", &iface])
    {
        let ips: Vec<IpAddr> = parse_resolvectl_dns(&out).into_iter().filter(|ip| !ip.is_loopback()).collect();
        if !ips.is_empty() {
            return Ok(ips);
        }
    }
    for path in [SYSTEMD_UPSTREAM_RESOLV, RESOLV_CONF] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let ips: Vec<IpAddr> = parse_resolv_conf(&text).into_iter().filter(|ip| !ip.is_loopback()).collect();
            if !ips.is_empty() {
                return Ok(ips);
            }
        }
    }
    Ok(Vec::new())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DnsBackup {
    Resolved {
        iface: String,
    },
    ResolvConf {
        symlink: Option<String>,
        content: Option<String>,
    },
}

/// The first line of the `/etc/resolv.conf` that [`dns_override`] writes.
const RESOLV_CONF_MARK: &str = "# Managed by Veil\n";

/// Whether `path` is the file that we wrote. Not when it is a link, or when a network manager has replaced it.
fn is_our_resolv_conf(path: &Path) -> bool {
    std::fs::read_link(path).is_err() && std::fs::read_to_string(path).is_ok_and(|c| c.starts_with(RESOLV_CONF_MARK))
}

fn uses_systemd_resolved() -> bool {
    let stub = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 53));
    let points_to_stub = std::fs::read_link(RESOLV_CONF)
        .is_ok_and(|p| p.to_string_lossy().contains("systemd/resolve"))
        || std::fs::read_to_string(RESOLV_CONF)
            .is_ok_and(|c| parse_resolv_conf(&c).contains(&stub));
    points_to_stub && Command::new("resolvectl").arg("status").output().is_ok_and(|o| o.status.success())
}

fn write_resolv_conf_atomic(content: &str) -> Result<()> {
    use std::io::Write;
    let tmp = Path::new("/etc/.veil-resolv.conf.tmp");
    match std::fs::remove_file(tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(tmp)
        .context("cannot create temporary resolv.conf")?;
    let res = (|| -> Result<()> {
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(tmp, RESOLV_CONF)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    res
}

/// Points system DNS at `servers`, backing up the previous configuration first.
pub fn dns_override(servers: &[IpAddr], backup_path: &Path) -> Result<()> {
    let tun_iface = TUN_IFACE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(iface) = tun_iface
        && uses_systemd_resolved()
    {
        if !backup_path.exists() {
            let backup = DnsBackup::Resolved { iface: iface.clone() };
            write_backup(backup_path, &serde_json::to_vec_pretty(&backup)?).context("cannot write DNS backup")?;
        }
        let ip_strings: Vec<String> = servers.iter().map(ToString::to_string).collect();
        let mut dns_args = vec!["dns", iface.as_str()];
        dns_args.extend(ip_strings.iter().map(String::as_str));
        run("resolvectl", &dns_args)?;
        run("resolvectl", &["domain", &iface, "~."])?;
        let _ = run("resolvectl", &["dnssec", &iface, "no"]);
        let _ = run("resolvectl", &["dnsovertls", &iface, "no"]);
        let _ = run("resolvectl", &["default-route", &iface, "yes"]);
        let _ = run("resolvectl", &["flush-caches"]);
        return Ok(());
    }

    // A file that is not ours is what the system uses now: on the first call, and again when the network
    // changed and its manager wrote the new servers over ours.
    if !backup_path.exists() || (!is_our_resolv_conf(Path::new(RESOLV_CONF)) && Path::new(RESOLV_CONF).exists()) {
        let symlink = std::fs::read_link(RESOLV_CONF).ok().map(|p| p.to_string_lossy().into_owned());
        let content = if symlink.is_none() {
            std::fs::read_to_string(RESOLV_CONF).ok()
        } else {
            None
        };
        let backup = DnsBackup::ResolvConf { symlink, content };
        write_backup(backup_path, &serde_json::to_vec_pretty(&backup)?).context("cannot write DNS backup")?;
    }
    use std::fmt::Write as _;
    let mut body = String::from(RESOLV_CONF_MARK);
    for ip in servers {
        let _ = writeln!(body, "nameserver {ip}");
    }
    write_resolv_conf_atomic(&body)?;
    Ok(())
}

/// Points DNS at `servers` again if something replaced our `/etc/resolv.conf`: names would be asked outside
/// the tunnel. With systemd-resolved the setting belongs to the TUN device, and nothing else writes it.
pub fn dns_keep(servers: &[IpAddr], backup_path: &Path) -> Result<bool> {
    let kind = std::fs::read(backup_path).ok().and_then(|d| serde_json::from_slice(&d).ok());
    let replaced = matches!(kind, Some(DnsBackup::ResolvConf { .. })) && !is_our_resolv_conf(Path::new(RESOLV_CONF));
    if replaced {
        dns_override(servers, backup_path)?;
    }
    Ok(replaced)
}

/// Restores DNS from `backup_path` and removes the backup file. No-op if absent.
pub fn dns_restore(backup_path: &Path) -> Result<bool> {
    let data = match std::fs::read(backup_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let backup: DnsBackup = match serde_json::from_slice(&data) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("corrupt DNS backup ({e:#}); moving {} aside", backup_path.display());
            let mut aside = backup_path.as_os_str().to_owned();
            aside.push(".corrupt");
            if std::fs::rename(backup_path, &aside).is_err() {
                let _ = std::fs::remove_file(backup_path);
            }
            return Ok(false);
        }
    };
    match backup {
        DnsBackup::Resolved { iface } => {
            let _ = run("resolvectl", &["revert", &iface]);
            let _ = run("resolvectl", &["flush-caches"]);
        }
        // Replaced since we wrote it (another network, a restart): newer than the backup, so it stays.
        DnsBackup::ResolvConf { .. }
            if Path::new(RESOLV_CONF).exists() && !is_our_resolv_conf(Path::new(RESOLV_CONF)) => {}
        DnsBackup::ResolvConf { symlink, content } => {
            if let Some(target) = symlink {
                let tmp = Path::new("/etc/.veil-resolv.conf.link.tmp");
                let _ = std::fs::remove_file(tmp);
                std::os::unix::fs::symlink(&target, tmp).context("cannot recreate resolv.conf symlink")?;
                std::fs::rename(tmp, RESOLV_CONF).context("cannot restore resolv.conf symlink")?;
            } else if let Some(text) = content {
                write_resolv_conf_atomic(&text)?;
            }
        }
    }
    match std::fs::remove_file(backup_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_route_parsing_and_metric_selection() {
        let out = "\
default via 10.0.0.1 dev wlan0 proto dhcp src 10.0.0.22 metric 600\n\
default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100\n\
default dev ppp0 scope link\n";
        let routes = parse_default_routes(out);
        assert_eq!(routes.len(), 3);
        let best = best_default(&routes).unwrap();
        assert_eq!(best.dev, "eth0");
        assert_eq!(best.via, Some("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn our_resolv_conf_is_recognised() {
        let dir = std::env::temp_dir().join(format!("veil-linux-rc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, link) = (dir.join("resolv.conf"), dir.join("link"));
        assert!(!is_our_resolv_conf(&file), "no file");
        std::fs::write(&file, format!("{RESOLV_CONF_MARK}nameserver 198.18.0.2\n")).unwrap();
        assert!(is_our_resolv_conf(&file));
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(!is_our_resolv_conf(&link), "we never write a link");
        std::fs::write(&file, "# Generated by NetworkManager\nnameserver 8.8.8.8\n").unwrap();
        assert!(!is_our_resolv_conf(&file));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn foreign_split_route_detection() {
        let table = "\
0.0.0.0/1 dev tun0 scope link\n\
default via 192.168.1.1 dev eth0\n\
128.0.0.0/1 dev wg0 scope link\n";
        assert_eq!(parse_foreign_split_routes(table, "tun0"), vec!["wg0"]);
        assert_eq!(parse_foreign_split_routes(table, "veil0"), vec!["tun0", "wg0"]);
    }

    #[test]
    fn dns_parsers() {
        let conf = "# comment\nsearch lan\nnameserver 1.1.1.1 # cloudflare\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_resolv_conf(conf),
            vec!["1.1.1.1".parse::<IpAddr>().unwrap(), "8.8.8.8".parse::<IpAddr>().unwrap()]
        );
        let rc = "Link 2 (eth0): 192.168.1.1 9.9.9.9#dns.quad9.net fe80::1%eth0\n";
        assert_eq!(
            parse_resolvectl_dns(rc),
            vec![
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "9.9.9.9".parse::<IpAddr>().unwrap(),
                "fe80::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn gvariant_list_format() {
        assert_eq!(gvariant_string_list(&["localhost", "127.0.0.0/8"]), "['localhost', '127.0.0.0/8']");
    }

    #[test]
    fn write_backup_is_atomic_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("veil-linux-wb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("b.json");
        write_backup(&p, b"one").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        write_backup(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dns_restore_missing_and_corrupt() {
        let dir = std::env::temp_dir().join(format!("veil-linux-dnsbk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("dns-backup.json");
        assert!(!dns_restore(&p).unwrap());
        std::fs::write(&p, b"{bad").unwrap();
        assert!(!dns_restore(&p).unwrap());
        assert!(!p.exists());
        assert!(dir.join("dns-backup.json.corrupt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
