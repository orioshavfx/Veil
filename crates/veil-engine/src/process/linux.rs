//! Linux: maps local sockets to owning processes via `/proc/net/*` and `/proc/<pid>/fd`,
//! and lists installed desktop applications from XDG `.desktop` entries.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::{AppEntry, ProcessInfo, Proto};

fn parse_proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()))
}

fn parse_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in hex.as_bytes().as_chunks::<8>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        let word = u32::from_str_radix(s, 16).ok()?;
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

fn addr_matches(entry_ip: IpAddr, want: IpAddr) -> bool {
    if entry_ip == want || entry_ip.is_unspecified() {
        return true;
    }
    match (entry_ip, want) {
        (IpAddr::V6(v6), IpAddr::V4(v4)) => v6.to_ipv4_mapped() == Some(v4),
        (IpAddr::V4(v4), IpAddr::V6(v6)) => v6.to_ipv4_mapped() == Some(v4),
        _ => false,
    }
}

/// Finds the socket inode owning `local` inside the contents of `/proc/net/{tcp,udp}{,6}`.
fn find_inode_in_table(table: &str, ipv6: bool, local: SocketAddr) -> Option<u64> {
    let mut fallback_unspec = None;
    for line in table.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(_slot), Some(local_col)) = (cols.next(), cols.next()) else {
            continue;
        };
        let Some((ip_hex, port_hex)) = local_col.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port != local.port() {
            continue;
        }
        let ip = if ipv6 {
            let Some(v6) = parse_proc_ipv6(ip_hex) else { continue };
            IpAddr::V6(v6)
        } else {
            let Some(v4) = parse_proc_ipv4(ip_hex) else { continue };
            IpAddr::V4(v4)
        };
        if !addr_matches(ip, local.ip()) {
            continue;
        }
        // Columns after local_address: rem(2), st(3), tx_rx(4), tr_tm(5), retrnsmt(6), uid(7), timeout(8), inode(9).
        let Some(inode) = cols.nth(7).and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        if !ip.is_unspecified() {
            return Some(inode);
        }
        fallback_unspec.get_or_insert(inode);
    }
    fallback_unspec
}

fn find_inode(proto: Proto, local: SocketAddr) -> Option<u64> {
    let (v4_path, v6_path) = match proto {
        Proto::Tcp => ("/proc/net/tcp", "/proc/net/tcp6"),
        Proto::Udp => ("/proc/net/udp", "/proc/net/udp6"),
    };
    let tables: [(&str, bool); 2] = if local.is_ipv4() {
        [(v4_path, false), (v6_path, true)]
    } else {
        [(v6_path, true), (v4_path, false)]
    };
    for (path, ipv6) in tables {
        if let Ok(content) = std::fs::read_to_string(path)
            && let Some(inode) = find_inode_in_table(&content, ipv6, local)
        {
            return Some(inode);
        }
    }
    None
}

fn find_pid_by_inode(inode: u64) -> Option<i32> {
    let target = format!("socket:[{inode}]");
    let proc_dir = std::fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path())
                && link.to_str() == Some(target.as_str())
            {
                return Some(pid);
            }
        }
    }
    None
}

fn pid_path(pid: i32) -> Option<String> {
    if let Ok(link) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        let raw = link.to_string_lossy();
        let clean = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
        if !clean.is_empty() {
            return Some(clean.to_string());
        }
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ---- Desktop entries (.desktop) ---------------------------------------------

#[derive(Debug, Clone)]
struct DesktopApp {
    name: String,
    exe: String,
}

fn extract_exec_exe(exec: &str) -> Option<String> {
    let mut tokens = exec.split_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        let unquoted = tok.trim_matches(['"', '\'']);
        let base = unquoted.rsplit('/').next().unwrap_or(unquoted);
        // Skip wrapper commands and environment assignments like `env FOO=1 firefox %u`.
        if base == "env" || base == "dbus-launch" || base == "nohup" {
            continue;
        }
        if base.contains('=') && !base.starts_with('/') {
            continue;
        }
        if matches!(base, "flatpak" | "snap") {
            // `flatpak run com.example.App` -> keep the app id or command argument if present.
            for arg in tokens.by_ref() {
                if !arg.starts_with('-') && arg != "run" {
                    let clean = arg.trim_matches(['"', '\'']);
                    return (!clean.is_empty()).then(|| clean.rsplit('.').next().unwrap_or(clean).to_string());
                }
            }
            return None;
        }
        if base.is_empty() || base.starts_with('%') {
            return None;
        }
        return Some(base.to_string());
    }
    None
}

fn parse_desktop_entry(text: &str) -> Option<DesktopApp> {
    let mut in_entry = false;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut is_app = false;
    let mut hidden = false;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_entry {
                break;
            }
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        match k.trim() {
            "Type" => is_app = v.trim() == "Application",
            "NoDisplay" | "Hidden" => {
                if v.trim().eq_ignore_ascii_case("true") {
                    hidden = true;
                }
            }
            "Name" if name.is_none() => {
                let v = v.trim();
                if !v.is_empty() {
                    name = Some(v.to_string());
                }
            }
            "Exec" if exec.is_none() => exec = Some(v.trim().to_string()),
            _ => {}
        }
    }
    if !is_app || hidden {
        return None;
    }
    let name = name?;
    let exe = extract_exec_exe(&exec?)?;
    Some(DesktopApp { name, exe })
}

fn desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
        dirs.push(Path::new(&data_home).join("applications"));
    } else if let Some(home) = std::env::var_os("HOME") {
        dirs.push(Path::new(&home).join(".local/share/applications"));
    }
    dirs.push(PathBuf::from("/usr/local/share/applications"));
    dirs.push(PathBuf::from("/usr/share/applications"));
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
    dirs.push(PathBuf::from("/var/lib/snapd/desktop/applications"));
    dirs
}

fn scan_desktop_apps() -> Vec<DesktopApp> {
    let mut apps = Vec::new();
    for dir in desktop_dirs() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(&path)
                && let Some(app) = parse_desktop_entry(&text)
            {
                apps.push(app);
            }
        }
    }
    apps
}

static DESKTOP_EXE_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

fn desktop_name_for_exe(exe: &str) -> Option<String> {
    let map = DESKTOP_EXE_MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for app in scan_desktop_apps() {
            m.entry(app.exe.to_lowercase()).or_insert(app.name);
        }
        m
    });
    map.get(&exe.to_lowercase()).cloned()
}

fn info_from_linux_path(pid: i32, path: String) -> ProcessInfo {
    let exe = path.rsplit('/').next().unwrap_or(&path).to_string();
    let app = desktop_name_for_exe(&exe);
    ProcessInfo { pid, exe, app, path, ancestors: Vec::new() }
}

static PATHS: Mutex<Option<HashMap<i32, String>>> = Mutex::new(None);

pub fn process_info(pid: i32) -> Option<ProcessInfo> {
    if let Some(p) = PATHS.lock().unwrap().get_or_insert_default().get(&pid) {
        return Some(info_from_linux_path(pid, p.clone()));
    }
    let path = pid_path(pid)?;
    let mut cache = PATHS.lock().unwrap();
    let map = cache.get_or_insert_default();
    if map.len() > 4096 {
        map.clear();
    }
    map.insert(pid, path.clone());
    Some(info_from_linux_path(pid, path))
}

/// The process that owns the local socket `local`.
pub fn find(proto: Proto, local: SocketAddr) -> Option<ProcessInfo> {
    let inode = find_inode(proto, local)?;
    let pid = find_pid_by_inode(inode)?;
    process_info(pid)
}

fn running_exe_names() -> HashSet<String> {
    let mut exes = HashSet::new();
    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return exes;
    };
    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if let Some(path) = pid_path(pid) {
            let exe = path.rsplit('/').next().unwrap_or(&path);
            if !exe.is_empty() {
                exes.insert(exe.to_lowercase());
            }
        }
    }
    exes
}

/// Display names of currently running desktop applications.
pub fn running_apps() -> Vec<String> {
    let running_exes = running_exe_names();
    let mut apps: Vec<String> = scan_desktop_apps()
        .into_iter()
        .filter(|a| running_exes.contains(&a.exe.to_lowercase()))
        .map(|a| a.name)
        .collect();
    apps.sort_by_key(|a| a.to_lowercase());
    apps.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    apps
}

/// Installed desktop applications, marked with whether they are currently running.
pub fn all_apps() -> Vec<AppEntry> {
    let running_exes = running_exe_names();
    let mut by_lower: HashMap<String, AppEntry> = HashMap::new();
    for app in scan_desktop_apps() {
        let running = running_exes.contains(&app.exe.to_lowercase());
        let key = app.name.to_lowercase();
        by_lower
            .entry(key)
            .and_modify(|e| e.running |= running)
            .or_insert(AppEntry { name: app.name, running });
    }
    let mut list: Vec<AppEntry> = by_lower.into_values().collect();
    list.sort_by_key(|a| a.name.to_lowercase());
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_own_tcp_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let info = find(Proto::Tcp, client.local_addr().unwrap()).expect("own TCP socket not found");
        assert_eq!(info.pid, std::process::id() as i32);
    }

    #[test]
    fn finds_own_udp_socket() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect("127.0.0.1:9").unwrap();
        let info = find(Proto::Udp, sock.local_addr().unwrap()).expect("own UDP socket not found");
        assert_eq!(info.pid, std::process::id() as i32);
    }

    #[test]
    fn parses_proc_net_tables() {
        let v4_hex = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let tcp = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {v4_hex}:0820 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0000000000000000\n"
        );
        let addr: SocketAddr = "127.0.0.1:2080".parse().unwrap();
        assert_eq!(find_inode_in_table(&tcp, false, addr), Some(98765));

        let v6_words = [
            u32::from_ne_bytes([0, 0, 0, 0]),
            u32::from_ne_bytes([0, 0, 0, 0]),
            u32::from_ne_bytes([0, 0, 0xFF, 0xFF]),
            u32::from_ne_bytes([127, 0, 0, 1]),
        ];
        let v6_hex = format!("{:08X}{:08X}{:08X}{:08X}", v6_words[0], v6_words[1], v6_words[2], v6_words[3]);
        let tcp6 = format!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {v6_hex}:0820 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 54321 1 0000000000000000\n"
        );
        assert_eq!(find_inode_in_table(&tcp6, true, addr), Some(54321));
    }

    #[test]
    fn parses_desktop_entries() {
        let firefox = "\
[Desktop Entry]\n\
Type=Application\n\
Name=Firefox\n\
Exec=env MOZ_ENABLE_WAYLAND=1 /usr/lib/firefox/firefox %u\n\
[Desktop Action new-window]\n\
Name=New Window\n";
        let app = parse_desktop_entry(firefox).unwrap();
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.exe, "firefox");

        let hidden = "[Desktop Entry]\nType=Application\nName=Hidden\nExec=/usr/bin/foo\nNoDisplay=true\n";
        assert!(parse_desktop_entry(hidden).is_none());
    }
}
