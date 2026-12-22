//! Windows: native Win32 system proxy (WinINet) and TUN routes/DNS (IP Helper API).
//!
//! Zero PowerShell, zero NRPT registry hacks. Routes and DNS are applied directly to
//! the Wintun adapter via Win32 IP Helper API and disappear automatically when the
//! adapter closes.

use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid,
    ConvertInterfaceLuidToIndex, CreateIpForwardEntry2, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, FreeMibTable,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry,
    IP_ADAPTER_ADDRESSES_LH, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW, SetInterfaceDnsSettings,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
    INTERNET_PER_CONN_PROXY_SERVER, InternetQueryOptionW, InternetSetOptionW,
    PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_INET,
};
use windows_sys::core::GUID;

use crate::{CleanupReport, TUN_ADAPTER_NAME, TunRoutes};

/// Hosts that never go through the proxy. WinINet takes `*` masks, not CIDR.
pub const BYPASS: &[&str] = &[
    "localhost",
    "127.*",
    "10.*",
    "192.168.*",
    "169.254.*",
    "100.64.*",
    "172.16.*",
    "172.17.*",
    "172.18.*",
    "172.19.*",
    "172.20.*",
    "172.21.*",
    "172.22.*",
    "172.23.*",
    "172.24.*",
    "172.25.*",
    "172.26.*",
    "172.27.*",
    "172.28.*",
    "172.29.*",
    "172.30.*",
    "172.31.*",
    "[::1]",
    "<local>",
];

static TUN_SETUP_LOCK: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
static TUN_NAME: Mutex<Option<String>> = Mutex::new(None);

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn from_wide_null(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

// ---- WinINet system proxy ---------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyBackup {
    flags: u32,
    proxy_server: String,
    proxy_bypass: String,
}

fn query_wininet_proxy() -> Result<ProxyBackup> {
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            Value: INTERNET_PER_CONN_OPTIONW_0 { pszValue: std::ptr::null_mut() },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { pszValue: std::ptr::null_mut() },
        },
    ];
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    let mut size = size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32;
    let ok = unsafe {
        InternetQueryOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut list).cast(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error()).context("InternetQueryOptionW failed");
    }
    let read_pwstr = |ptr: *mut u16| -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            String::from_utf16_lossy(slice)
        }
    };
    let flags = unsafe { options[0].Value.dwValue };
    let proxy_server = read_pwstr(unsafe { options[1].Value.pszValue });
    let proxy_bypass = read_pwstr(unsafe { options[2].Value.pszValue });
    Ok(ProxyBackup { flags, proxy_server, proxy_bypass })
}

fn apply_wininet_proxy(flags: u32, server: &str, bypass: &str) -> Result<()> {
    let mut server_w = to_wide_null(server);
    let mut bypass_w = to_wide_null(bypass);
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            Value: INTERNET_PER_CONN_OPTIONW_0 { pszValue: server_w.as_mut_ptr() },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { pszValue: bypass_w.as_mut_ptr() },
        },
    ];
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    let ok = unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut list).cast(),
            size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error()).context("InternetSetOptionW failed");
    }
    unsafe {
        let _ = InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        let _ = InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
    Ok(())
}

/// Enables the Windows system proxy via WinINet; saves original settings to `backup_path`.
pub fn enable(host: &str, port: u16, backup_path: &Path) -> Result<()> {
    if !backup_path.exists() {
        let backup = query_wininet_proxy().unwrap_or(ProxyBackup {
            flags: PROXY_TYPE_DIRECT,
            proxy_server: String::new(),
            proxy_bypass: String::new(),
        });
        if let Some(parent) = backup_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(backup_path, serde_json::to_vec_pretty(&backup)?).context("cannot write proxy backup")?;
    }
    let server = format!("{host}:{port}");
    let bypass = BYPASS.join(";");
    apply_wininet_proxy(PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, &server, &bypass)?;
    tracing::info!("Windows system proxy set to {server}");
    Ok(())
}

/// Restores Windows system proxy settings from `backup_path` and removes the backup.
pub fn restore(backup_path: &Path) -> Result<bool> {
    let data = match std::fs::read(backup_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let backup: ProxyBackup = serde_json::from_slice(&data).context("corrupt proxy backup")?;
    apply_wininet_proxy(backup.flags, &backup.proxy_server, &backup.proxy_bypass)?;
    let _ = std::fs::remove_file(backup_path);
    Ok(true)
}

pub fn primary_service() -> Option<String> {
    default_interface().ok()
}

// ---- Win32 IP Helper API helpers --------------------------------------------

fn alias_to_luid(alias: &str) -> Result<NET_LUID_LH> {
    let wide = to_wide_null(alias);
    let mut luid = NET_LUID_LH { Value: 0 };
    let rc = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &raw mut luid) };
    if rc != NO_ERROR {
        bail!("ConvertInterfaceAliasToLuid({alias:?}) failed with error {rc}");
    }
    Ok(luid)
}

fn luid_to_alias(luid: &NET_LUID_LH) -> Result<String> {
    let mut buf = [0u16; 257];
    let rc = unsafe { ConvertInterfaceLuidToAlias(luid, buf.as_mut_ptr(), buf.len()) };
    if rc != NO_ERROR {
        bail!("ConvertInterfaceLuidToAlias failed with error {rc}");
    }
    Ok(from_wide_null(&buf))
}

fn luid_to_guid(luid: &NET_LUID_LH) -> Result<GUID> {
    let mut guid = GUID { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
    let rc = unsafe { ConvertInterfaceLuidToGuid(luid, &raw mut guid) };
    if rc != NO_ERROR {
        bail!("ConvertInterfaceLuidToGuid failed with error {rc}");
    }
    Ok(guid)
}

/// The LUID of the interface named `alias`: it identifies the interface in packet filter rules, and a new
/// adapter of the same name gets another one.
pub fn interface_luid(alias: &str) -> Result<u64> {
    let luid = alias_to_luid(alias)?;
    Ok(unsafe { luid.Value })
}

pub fn interface_index(alias: &str) -> Result<NonZeroU32> {
    let luid = alias_to_luid(alias)?;
    let mut idx = 0u32;
    let rc = unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut idx) };
    if rc != NO_ERROR {
        bail!("ConvertInterfaceLuidToIndex({alias:?}) failed with error {rc}");
    }
    NonZeroU32::new(idx).context("interface index is 0")
}

fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    sa.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } },
        sin_zero: [0; 8],
    };
    sa
}

fn sockaddr_v6(ip: Ipv6Addr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    sa.Ipv6 = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: ip.octets() } },
        Anonymous: unsafe { std::mem::zeroed() },
    };
    sa
}

fn ip_from_sockaddr_inet(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    let family = unsafe { sa.si_family };
    if family == AF_INET {
        let addr = unsafe { sa.Ipv4.sin_addr.S_un.S_addr };
        Some(IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())))
    } else if family == AF_INET6 {
        let bytes = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct BestDefault {
    alias: String,
    gateway: IpAddr,
    index: NonZeroU32,
}

/// The IPv4 metric of an interface; 0 when it cannot be read.
fn interface_metric(luid: &NET_LUID_LH) -> u32 {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = AF_INET;
    row.InterfaceLuid = *luid;
    if unsafe { GetIpInterfaceEntry(&raw mut row) } == NO_ERROR { row.Metric } else { 0 }
}

fn best_ipv4_default() -> Result<BestDefault> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIpForwardTable2(AF_INET, &raw mut table) };
    if rc != NO_ERROR || table.is_null() {
        bail!("GetIpForwardTable2 failed with error {rc}");
    }
    let count = unsafe { (*table).NumEntries as usize };
    let best = best_default_of(unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) });
    unsafe { FreeMibTable(table.cast()) };
    best.context("no active IPv4 default route (offline?)")
}

/// The default route Windows would use, the TUN's own left out.
fn best_default_of(rows: &[MIB_IPFORWARD_ROW2]) -> Option<BestDefault> {
    let mut best: Option<(u32, BestDefault)> = None;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        let Some(gateway) = ip_from_sockaddr_inet(&row.NextHop) else { continue };
        if gateway.is_unspecified() {
            continue;
        }
        let Ok(alias) = luid_to_alias(&row.InterfaceLuid) else { continue };
        if alias.eq_ignore_ascii_case(TUN_ADAPTER_NAME) {
            continue;
        }
        let Some(index) = NonZeroU32::new(row.InterfaceIndex) else { continue };
        // Windows chooses by the sum of the route's and the interface's metric.
        let metric = row.Metric.saturating_add(interface_metric(&row.InterfaceLuid));
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, BestDefault { alias, gateway, index }));
        }
    }
    best.map(|(_, b)| b)
}

pub fn default_interface() -> Result<String> {
    Ok(best_ipv4_default()?.alias)
}

pub fn default_gateway() -> Result<IpAddr> {
    Ok(best_ipv4_default()?.gateway)
}

pub fn default_route_snapshot() -> Result<(String, Option<IpAddr>, Vec<IpAddr>)> {
    let b = best_ipv4_default()?;
    let dns = system_dns().unwrap_or_default();
    Ok((b.alias, Some(b.gateway), dns))
}

fn create_route(luid: NET_LUID_LH, dst: SOCKADDR_INET, prefix_len: u8, next_hop: SOCKADDR_INET, metric: u32) -> Result<()> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&raw mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = dst;
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = next_hop;
    row.Metric = metric;
    let rc = unsafe { CreateIpForwardEntry2(&raw const row) };
    if rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS {
        Ok(())
    } else {
        bail!("CreateIpForwardEntry2 failed with error {rc}")
    }
}

fn delete_route(luid: NET_LUID_LH, dst: SOCKADDR_INET, prefix_len: u8, next_hop: SOCKADDR_INET) {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&raw mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = dst;
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = next_hop;
    let rc = unsafe { DeleteIpForwardEntry2(&raw const row) };
    if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
        tracing::debug!("DeleteIpForwardEntry2 returned {rc}");
    }
}

fn parse_v4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip, prefix) = cidr.split_once('/').context("invalid CIDR")?;
    Ok((ip.parse()?, prefix.parse()?))
}

/// Adds split routes sending traffic into the Wintun adapter `iface`.
pub fn add_tun_routes(iface: &str, routes: TunRoutes) -> Result<()> {
    let luid = alias_to_luid(iface)?;
    for net in routes.v4() {
        let (ip, prefix) = parse_v4_cidr(net)?;
        create_route(luid, sockaddr_v4(ip), prefix, sockaddr_v4(Ipv4Addr::UNSPECIFIED), 1)?;
    }
    if routes == TunRoutes::All {
        for (ip, prefix) in [(Ipv6Addr::UNSPECIFIED, 1u8), (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1u8)] {
            if let Err(e) = create_route(luid, sockaddr_v6(ip), prefix, sockaddr_v6(Ipv6Addr::UNSPECIFIED), 1) {
                tracing::debug!("IPv6 TUN route skipped: {e:#}");
            }
        }
    }
    *TUN_NAME.lock().unwrap_or_else(|e| e.into_inner()) = Some(iface.to_string());
    Ok(())
}

/// Best-effort removal of TUN split routes (Windows also removes them when Wintun closes).
pub fn remove_tun_routes(iface: &str) {
    if let Ok(luid) = alias_to_luid(iface) {
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            if let Ok((ip, prefix)) = parse_v4_cidr(net) {
                delete_route(luid, sockaddr_v4(ip), prefix, sockaddr_v4(Ipv4Addr::UNSPECIFIED));
            }
        }
        for (ip, prefix) in [(Ipv6Addr::UNSPECIFIED, 1u8), (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1u8)] {
            delete_route(luid, sockaddr_v6(ip), prefix, sockaddr_v6(Ipv6Addr::UNSPECIFIED));
        }
    }
    let mut guard = TUN_NAME.lock().unwrap_or_else(|e| e.into_inner());
    if guard.as_deref() == Some(iface) {
        *guard = None;
    }
}

pub fn add_scoped_default(_phys: &str, _gateway: IpAddr) -> bool {
    false
}

pub fn remove_scoped_default(_phys: &str) {}

pub fn add_host_route(ip: IpAddr, gateway: IpAddr) -> bool {
    let (IpAddr::V4(dst), IpAddr::V4(gw)) = (ip, gateway) else {
        return false;
    };
    let Ok(def) = best_ipv4_default() else { return false };
    let Ok(luid) = alias_to_luid(&def.alias) else { return false };
    create_route(luid, sockaddr_v4(dst), 32, sockaddr_v4(gw), 1).is_ok()
}

pub fn remove_host_route(ip: IpAddr) {
    if let Ok(def) = best_ipv4_default() {
        remove_host_route_via(ip, Some(def.gateway));
    }
}

pub fn remove_host_route_via(ip: IpAddr, gateway: Option<IpAddr>) {
    let Some(gateway) = gateway else {
        remove_host_route(ip);
        return;
    };
    let (IpAddr::V4(dst), IpAddr::V4(gw)) = (ip, gateway) else {
        return;
    };
    if let Ok(def) = best_ipv4_default()
        && let Ok(luid) = alias_to_luid(&def.alias)
    {
        delete_route(luid, sockaddr_v4(dst), 32, sockaddr_v4(gw));
    }
}

// ---- Native DNS (IP Helper API) ---------------------------------------------

/// Reads DNS servers configured on the active physical adapter via `GetAdaptersAddresses`.
pub fn system_dns() -> Result<Vec<IpAddr>> {
    let target_idx = best_ipv4_default().ok().map(|b| b.index.get());
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut size = 16 * 1024u32;
    let mut buf = vec![0u8; size as usize];
    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &raw mut size)
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        if rc != NO_ERROR {
            bail!("GetAdaptersAddresses failed with error {rc}");
        }
        break;
    }

    let mut servers = Vec::new();
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        let if_idx = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        if target_idx.is_none_or(|want| want == if_idx) {
            let mut dns = adapter.FirstDnsServerAddress;
            while !dns.is_null() {
                let addr = unsafe { (*dns).Address.lpSockaddr };
                if !addr.is_null() {
                    let family = unsafe { (*addr).sa_family };
                    if family == AF_INET {
                        let sin = unsafe { &*addr.cast::<SOCKADDR_IN>() };
                        let ip = IpAddr::V4(Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes()));
                        if !ip.is_loopback() && !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    } else if family == AF_INET6 {
                        let sin6 = unsafe { &*addr.cast::<SOCKADDR_IN6>() };
                        let ip = IpAddr::V6(Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte }));
                        if !ip.is_loopback() && !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    }
                }
                dns = unsafe { (*dns).Next };
            }
            if target_idx.is_some() {
                break;
            }
        }
        ptr = adapter.Next;
    }
    Ok(servers)
}

/// Applies DNS servers directly to the Wintun adapter via `SetInterfaceDnsSettings`.
pub fn dns_override(servers: &[IpAddr], _backup_path: &Path) -> Result<()> {
    let iface = TUN_NAME
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| TUN_ADAPTER_NAME.to_string());
    let luid = alias_to_luid(&iface)?;
    let guid = luid_to_guid(&luid)?;
    let list = servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let mut wide = to_wide_null(&list);
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER),
        Domain: std::ptr::null_mut(),
        NameServer: wide.as_mut_ptr(),
        SearchList: std::ptr::null_mut(),
        RegistrationEnabled: 0,
        RegisterAdapterName: 0,
        EnableLLMNR: 0,
        QueryAdapterName: 0,
        ProfileNameServer: std::ptr::null_mut(),
    };
    let rc = unsafe { SetInterfaceDnsSettings(guid, &raw const settings) };
    if rc != NO_ERROR {
        bail!("SetInterfaceDnsSettings({iface:?}) failed with error {rc}");
    }
    Ok(())
}

/// Clears DNS settings on the Wintun adapter if it still exists.
pub fn dns_restore(backup_path: &Path) -> Result<bool> {
    if let Some(iface) = TUN_NAME.lock().unwrap_or_else(|e| e.into_inner()).clone()
        && let Ok(luid) = alias_to_luid(&iface)
        && let Ok(guid) = luid_to_guid(&luid)
    {
        let mut empty = to_wide_null("");
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(DNS_SETTING_NAMESERVER),
            Domain: std::ptr::null_mut(),
            NameServer: empty.as_mut_ptr(),
            SearchList: std::ptr::null_mut(),
            RegistrationEnabled: 0,
            RegisterAdapterName: 0,
            EnableLLMNR: 0,
            QueryAdapterName: 0,
            ProfileNameServer: std::ptr::null_mut(),
        };
        let _ = unsafe { SetInterfaceDnsSettings(guid, &raw const settings) };
    }
    let existed = backup_path.exists();
    let _ = std::fs::remove_file(backup_path);
    Ok(existed)
}

// ---- Compatibility stubs (to be removed in Stage 2 with Windows Service) ----

/// Send-safe guard serializing TUN setup/teardown across blocking threads.
pub struct TunSetupGuard(());

impl Drop for TunSetupGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &TUN_SETUP_LOCK;
        let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
        *held = false;
        cvar.notify_one();
    }
}

pub fn tun_setup_lock() -> TunSetupGuard {
    let (lock, cvar) = &TUN_SETUP_LOCK;
    let mut held = lock.lock().unwrap_or_else(|e| e.into_inner());
    while *held {
        held = cvar.wait(held).unwrap_or_else(|e| e.into_inner());
    }
    *held = true;
    TunSetupGuard(())
}

pub fn wait_tun_address(iface: &str) -> Result<()> {
    let timeout = Duration::from_secs(10);
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if alias_to_luid(iface).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("TUN adapter {iface:?} did not appear within {}s", timeout.as_secs())
}

pub fn nrpt_enable(_servers: &[IpAddr]) -> Result<()> {
    Ok(())
}

pub fn nrpt_disable() -> Result<()> {
    Ok(())
}

pub fn nrpt_disable_fast() -> Result<()> {
    Ok(())
}

pub fn system_resolver_works() -> bool {
    true
}

pub fn cleanup_orphan_host_routes(_gateway: IpAddr) {}

pub fn tun_cleanup() -> CleanupReport {
    remove_tun_routes(TUN_ADAPTER_NAME);
    CleanupReport::default()
}

pub fn tun_cleanup_if_orphaned() -> Option<CleanupReport> {
    Some(CleanupReport::default())
}

pub fn tun_cleanup_own() {}

pub fn tun_cleanup_session_end() {}

pub fn tun_leftovers_suspected() -> bool {
    false
}

pub fn spawn_tun_guard() {}

pub fn tun_guard(_pid: u32) -> Result<()> {
    Ok(())
}

pub fn spawn_proxy_guard(_addr: &str, _port: u16, _backup: &Path) {}

pub fn proxy_guard(_pid: u32, _addr: &str, _backup: &Path) {}
