//! The Windows Filtering Platform (WFP) backend of the kill switch.
//!
//! Veil owns one provider and one sublayer (weight 0xFFFF, the highest). Every change of the block is one
//! WFP transaction: the filters of the old block are deleted and the new ones added, so the classifier
//! sees either set and never a gap. The filters of a block are static: they outlive the helper's process and
//! are gone after a reboot, like a pf anchor and an nftables table.
//!
//! "Block after reboot" is a second, persistent set, which the Base Filtering Engine (BFE) restores at
//! boot before any program runs, plus a boot-time copy that the TCP/IP driver enforces until BFE is up.
//! Both sit below every filter of a running block, so they decide only while no block is loaded. After an
//! explicit Off they are covered by one permit per layer ([`NAME_OFF`]) that a reboot removes.
//!
//! Within the sublayer the matching filter with the highest weight decides. Permits are soft, so another
//! firewall can still block; blocks are hard, so no other firewall can open what Veil blocks.
//!
//! Rendering ([`render_wfp`] and friends) is pure and compiled on every OS, so its tests run anywhere. Each filter
//! carries its own description ([`FilterSpec::line`]), which is what [`kernel_anchor`] reads back.

use super::*;

/// The interface alias of the TUN adapter. Only this name gets TUN rules.
pub const TUN_ALIAS: &str = "Veil";
/// The TUN's own resolver. The engine probes it before it changes anything in the system, which happens
/// while the block is still in the Boot phase.
const TUN_RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));

/// Provider and sublayer. veil-rescue.ps1 names them too.
pub const PROVIDER_KEY: u128 = 0xab39f93a_c254_4bed_9e68_bf111eb2039b;
pub const SUBLAYER_KEY: u128 = 0x903e235a_09b5_44ba_8360_e6e6cd3bbc3d;
/// The filter keys: this base plus the set (`<< 16`) plus the position in the set, so that
/// veil-rescue.ps1 can delete every filter without listing them first.
pub const FILTER_KEY_BASE: u128 = 0x5e1f0000_7665_696c_a000_000000000000;
/// No set is larger than this (the rescue script tries this many keys per set).
pub const MAX_FILTERS: usize = 512;

/// The service SID of `dev.veil.helper` (`NT SERVICE\dev.veil.helper`): SHA-1 of the upper-case name.
pub const SERVICE_SID: &str = "S-1-5-80-4260068100-607148790-3996666359-3980698332-181136715";

/// Tailscale's address ranges (the constants of [`TAILSCALE_V4`] and [`TAILSCALE_V6`] as addresses).
const TAILNET_V4: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);
const TAILNET_V6: (std::net::Ipv6Addr, u8) = (std::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);
/// Who may be Tailscale's service: the system account.
pub const TAILSCALED_SDDL: &str = "O:SYG:SYD:(A;;CC;;;SY)";

pub const NAME_OFF: &str = "veil:off";
const NAME_SERVER: &str = "veil:server";
const NAME_DNS_GUARD: &str = "veil:dns-guard";

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

/// Weights of a running block. The dns block outranks the LAN and server permits, and is outranked by the TUN,
/// loopback and engine permits.
const W_OFF: u8 = 15;
const W_ALWAYS: u8 = 13;
const W_DNS_BLOCK: u8 = 12;
const W_PERMIT: u8 = 11;
const W_BLOCK: u8 = 10;
/// Weights of the persistent copy (permit, block) and of the boot-time copy.
const W_PERSISTENT: (u8, u8) = (3, 2);
const W_BOOT_TIME: (u8, u8) = (1, 0);

const LAN_V4: [(Ipv4Addr, u8); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
];
const MULTICAST_V4: (Ipv4Addr, u8) = (Ipv4Addr::new(224, 0, 0, 0), 4);
const LINK_LOCAL_V6: (std::net::Ipv6Addr, u8) = (std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
const MULTICAST_V6: (std::net::Ipv6Addr, u8) = (std::net::Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8);

/// Where a filter sits. Connect: outbound connections and the first packet of an outbound flow. Accept:
/// inbound ones. Forward: packets routed for others (WSL2, virtual machines, the mobile hotspot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    AcceptV4,
    AcceptV6,
    ForwardV4,
    ForwardV6,
}

pub const LAYERS: [Layer; 6] =
    [Layer::ConnectV4, Layer::ConnectV6, Layer::AcceptV4, Layer::AcceptV6, Layer::ForwardV4, Layer::ForwardV6];
const CONNECT: [Layer; 2] = [Layer::ConnectV4, Layer::ConnectV6];
const ALE: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::AcceptV4, Layer::AcceptV6];

impl Layer {
    fn name(self) -> &'static str {
        match self {
            Layer::ConnectV4 => "connect4",
            Layer::ConnectV6 => "connect6",
            Layer::AcceptV4 => "accept4",
            Layer::AcceptV6 => "accept6",
            Layer::ForwardV4 => "forward4",
            Layer::ForwardV6 => "forward6",
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn is_forward(self) -> bool {
        matches!(self, Layer::ForwardV4 | Layer::ForwardV6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

/// One condition. Conditions on the same field are alternatives; different fields must all match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cond {
    Loopback,
    Protocol(u8),
    /// The peer's address (Forward layers: the destination).
    Remote(IpAddr, u8),
    /// Our own address (inbound multicast is addressed to the group).
    Local(IpAddr, u8),
    RemotePort(u16),
    LocalPort(u16),
    /// The ICMP type. WFP keeps it in the local port field.
    IcmpType(u8),
    /// The TUN adapter by LUID (Forward layers: the interface the packet leaves through).
    Tun(u64),
    /// The helper itself: its installed executable, run by its own service (see [`SERVICE_SID`]).
    Engine,
    /// A virtual adapter, such as Tailscale's: never Wi-Fi or Ethernet.
    VirtualAdapter,
    /// Tailscale's service: its installed executable, run by the system account.
    Tailscaled,
}

impl Cond {
    fn text(&self) -> String {
        match self {
            Cond::Loopback => "loopback".into(),
            Cond::Protocol(p) => format!("proto={p}"),
            Cond::Remote(ip, prefix) => format!("remote={ip}/{prefix}"),
            Cond::Local(ip, prefix) => format!("local={ip}/{prefix}"),
            Cond::RemotePort(p) => format!("rport={p}"),
            Cond::LocalPort(p) => format!("lport={p}"),
            Cond::IcmpType(t) => format!("icmp={t}"),
            Cond::Tun(luid) => format!("tun={luid}"),
            Cond::Engine => "engine".into(),
            Cond::VirtualAdapter => "virtual".into(),
            Cond::Tailscaled => "tailscaled".into(),
        }
    }
}

/// How long a filter lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// Until it is deleted or the machine restarts (a running block, and [`NAME_OFF`]).
    Static,
    /// Until it is deleted; BFE restores it at every start.
    Persistent,
    /// Enforced by the TCP/IP driver from its start until BFE is up.
    BootTime,
}

/// One filter, independent of the Windows API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub layer: Layer,
    pub weight: u8,
    pub action: Action,
    pub name: String,
    pub lifetime: Lifetime,
    pub conds: Vec<Cond>,
}

impl FilterSpec {
    fn new(layer: Layer, weight: u8, action: Action, name: &str, conds: Vec<Cond>) -> Self {
        Self { layer, weight, action, name: name.into(), lifetime: Lifetime::Static, conds }
    }

    /// The filter as one line of text: also its description in WFP, which is how a restarted helper and the
    /// watchdog read the block back.
    pub fn line(&self) -> String {
        let action = match self.action {
            Action::Permit => "permit",
            Action::Block => "block",
        };
        let mut out = format!("{} {action} {} w={}", self.name, self.layer.name(), self.weight);
        for c in &self.conds {
            out.push(' ');
            out.push_str(&c.text());
        }
        out
    }
}

/// The filters as text, one line each, sorted: what [`Engaged::loaded`] holds.
pub fn canonical(filters: &[FilterSpec]) -> String {
    join_lines(filters.iter().map(FilterSpec::line).collect())
}

fn join_lines(mut lines: Vec<String>) -> String {
    lines.sort();
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn host(ip: IpAddr) -> Cond {
    Cond::Remote(ip, if ip.is_ipv4() { 32 } else { 128 })
}

fn connect_layer(ip: IpAddr) -> Layer {
    if ip.is_ipv4() { Layer::ConnectV4 } else { Layer::ConnectV6 }
}

fn permit(layer: Layer, name: &str, conds: Vec<Cond>) -> FilterSpec {
    FilterSpec::new(layer, W_PERMIT, Action::Permit, name, conds)
}

fn always(layer: Layer, name: &str, conds: Vec<Cond>) -> FilterSpec {
    FilterSpec::new(layer, W_ALWAYS, Action::Permit, name, conds)
}

/// Every phase: loopback, DHCP, the local network, neighbour discovery and the servers.
fn common(servers: &[(IpAddr, u16)], gateway: Option<Ipv4Addr>) -> Vec<FilterSpec> {
    let mut out: Vec<FilterSpec> = ALE.iter().map(|l| always(*l, "veil:lo", vec![Cond::Loopback])).collect();
    // DHCP: requests to broadcast, renewals to the gateway when it is known, and the answers.
    let dhcp = |to: Ipv4Addr| {
        vec![Cond::Protocol(UDP), Cond::LocalPort(68), Cond::RemotePort(67), host(IpAddr::V4(to))]
    };
    out.push(permit(Layer::ConnectV4, "veil:dhcp", dhcp(Ipv4Addr::BROADCAST)));
    if let Some(gw) = gateway {
        out.push(permit(Layer::ConnectV4, "veil:dhcp", dhcp(gw)));
    }
    out.push(permit(
        Layer::AcceptV4,
        "veil:dhcp",
        vec![Cond::Protocol(UDP), Cond::LocalPort(68), Cond::RemotePort(67)],
    ));
    // The local network, both ways. Inbound multicast is addressed to the group, not to us.
    let lan_v4: Vec<Cond> = LAN_V4.iter().map(|(ip, p)| Cond::Remote(IpAddr::V4(*ip), *p)).collect();
    let mut lan_v4_out = lan_v4.clone();
    lan_v4_out.push(Cond::Remote(IpAddr::V4(MULTICAST_V4.0), MULTICAST_V4.1));
    let link_v6 = Cond::Remote(IpAddr::V6(LINK_LOCAL_V6.0), LINK_LOCAL_V6.1);
    let lan_v6_out = vec![link_v6, Cond::Remote(IpAddr::V6(MULTICAST_V6.0), MULTICAST_V6.1)];
    out.push(permit(Layer::ConnectV4, "veil:lan", lan_v4_out.clone()));
    out.push(permit(Layer::ConnectV6, "veil:lan", lan_v6_out.clone()));
    out.push(permit(Layer::AcceptV4, "veil:lan", lan_v4));
    out.push(permit(
        Layer::AcceptV4,
        "veil:lan",
        vec![Cond::Local(IpAddr::V4(MULTICAST_V4.0), MULTICAST_V4.1)],
    ));
    out.push(permit(Layer::AcceptV6, "veil:lan", vec![link_v6]));
    out.push(permit(
        Layer::AcceptV6,
        "veil:lan",
        vec![Cond::Local(IpAddr::V6(MULTICAST_V6.0), MULTICAST_V6.1)],
    ));
    out.push(permit(Layer::ForwardV4, "veil:lan", lan_v4_out));
    out.push(permit(Layer::ForwardV6, "veil:lan", lan_v6_out));
    // IPv6 neighbour discovery, which cannot leave the link: router and neighbour solicitation,
    // neighbour advertisement; inbound also router advertisement and redirect.
    let nd = |types: &[u8]| {
        let mut c = vec![Cond::Protocol(ICMPV6)];
        c.extend(types.iter().map(|t| Cond::IcmpType(*t)));
        c
    };
    out.push(permit(Layer::ConnectV6, "veil:nd", nd(&[133, 135, 136])));
    out.push(permit(Layer::AcceptV6, "veil:nd", nd(&[134, 135, 136, 137])));
    for (ip, port) in servers {
        out.push(permit(
            connect_layer(*ip),
            NAME_SERVER,
            vec![Cond::Protocol(TCP), Cond::Protocol(UDP), host(*ip), Cond::RemotePort(*port)],
        ));
    }
    out
}

/// The last rule of every layer: block. Its name carries the phase (see [`adopted_phase`]).
fn block_all(weight: u8, name: &str) -> impl Iterator<Item = FilterSpec> {
    LAYERS.iter().map(move |l| FilterSpec::new(*l, weight, Action::Block, name, Vec::new()))
}

/// Always part of a session: traffic between two Tailscale addresses on a virtual adapter, both ways. Below
/// the DNS block, so Tailscale's resolver stays closed. An exit node stays closed too: the sites behind it are
/// not Tailscale addresses.
fn tailscale() -> Vec<FilterSpec> {
    let v4 = (IpAddr::V4(TAILNET_V4.0), TAILNET_V4.1);
    let v6 = (IpAddr::V6(TAILNET_V6.0), TAILNET_V6.1);
    [(Layer::ConnectV4, v4), (Layer::AcceptV4, v4), (Layer::ConnectV6, v6), (Layer::AcceptV6, v6)]
        .into_iter()
        .map(|(layer, (ip, prefix))| {
            let conds = vec![Cond::Local(ip, prefix), Cond::Remote(ip, prefix), Cond::VirtualAdapter];
            permit(layer, "veil:tailscale", conds)
        })
        .collect()
}

/// Where Tailscale is installed: the encrypted traffic of its service. On Windows the service binds it to the
/// physical adapter by itself, past every VPN, so without this Tailscale is offline during a session.
pub fn render_tailscaled() -> Vec<FilterSpec> {
    CONNECT.iter().map(|l| permit(*l, "veil:tailscaled", vec![Cond::Tailscaled])).collect()
}

/// The filters of one block. `tun_luid` is the TUN adapter's LUID; without it (or with a TUN name other than
/// [`TUN_ALIAS`]) a Session gets no TUN permits at all.
pub fn render_wfp(e: &Engaged, tun_luid: Option<u64>) -> Vec<FilterSpec> {
    let mut out = common(&e.servers, e.gateway);
    match &e.phase {
        // The engine asks its own resolver on the TUN once before it goes on (and before the TUN is named
        // in the rules). The address belongs to the TUN's private range and exists nowhere else.
        Phase::Boot => out.push(always(
            Layer::ConnectV4,
            "veil:probe",
            vec![Cond::Engine, Cond::Protocol(UDP), host(TUN_RESOLVER), Cond::RemotePort(53)],
        )),
        Phase::Session { tun } => {
            if let Some(luid) = tun_luid.filter(|_| tun == TUN_ALIAS) {
                out.extend(LAYERS.iter().map(|l| always(*l, "veil:tun", vec![Cond::Tun(luid)])));
            }
            out.extend(CONNECT.iter().map(|l| always(*l, "veil:engine", vec![Cond::Engine])));
            out.extend(tailscale());
            // Windows asks the resolvers of every adapter at once. Without this the router (part of the local
            // network) would see every name.
            out.extend(CONNECT.iter().map(|l| {
                FilterSpec::new(*l, W_DNS_BLOCK, Action::Block, "veil:dns", vec![Cond::RemotePort(53)])
            }));
        }
        Phase::Held => {
            out.extend(CONNECT.iter().map(|l| {
                always(
                    *l,
                    "veil:engine-dns",
                    vec![Cond::Engine, Cond::Protocol(TCP), Cond::Protocol(UDP), Cond::RemotePort(53)],
                )
            }));
            for ip in &e.github {
                out.push(always(
                    connect_layer(*ip),
                    "veil:github",
                    vec![Cond::Engine, Cond::Protocol(TCP), host(*ip), Cond::RemotePort(443)],
                ));
            }
        }
    }
    out.extend(block_all(W_BLOCK, &format!("veil:{}", e.phase.name())));
    out
}

/// "Block after reboot": the server-only block in its persistent and boot-time copies.
pub fn render_persistent(servers: &[(IpAddr, u16)]) -> Vec<FilterSpec> {
    let mut out = Vec::new();
    for (lifetime, name, (w_permit, w_block)) in [
        (Lifetime::Persistent, "veil:persist", W_PERSISTENT),
        (Lifetime::BootTime, "veil:boot-time", W_BOOT_TIME),
    ] {
        out.extend(common(servers, None).into_iter().chain(block_all(0, name)).map(|mut f| {
            f.weight = if f.action == Action::Permit { w_permit } else { w_block };
            f.name = name.into();
            f.lifetime = lifetime;
            f
        }));
    }
    out
}

/// Off while "block after reboot" is armed: covers the persistent block until the next restart.
pub fn render_off() -> Vec<FilterSpec> {
    LAYERS.iter().map(|l| FilterSpec::new(*l, W_OFF, Action::Permit, NAME_OFF, Vec::new())).collect()
}

/// A TUN session without the kill switch: names are asked through the tunnel only (see `veil:dns`). Held by
/// a session of the helper's process, so it cannot outlive it.
pub fn render_dns_guard(tun_luid: u64) -> Vec<FilterSpec> {
    let mut out: Vec<FilterSpec> = Vec::new();
    for l in CONNECT {
        out.push(always(l, NAME_DNS_GUARD, vec![Cond::Loopback]));
        out.push(always(l, NAME_DNS_GUARD, vec![Cond::Tun(tun_luid)]));
        out.push(always(l, NAME_DNS_GUARD, vec![Cond::Engine]));
        out.push(FilterSpec::new(l, W_DNS_BLOCK, Action::Block, NAME_DNS_GUARD, vec![Cond::RemotePort(53)]));
    }
    out
}

/// The server endpoints in the text of a block (see [`FilterSpec::line`]).
pub fn servers_in_wfp(text: &str) -> Vec<(IpAddr, u16)> {
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some(NAME_SERVER) {
            continue;
        }
        let (mut ip, mut port) = (None, None);
        for w in words {
            if let Some(v) = w.strip_prefix("remote=") {
                ip = v.split('/').next().and_then(|a| a.parse::<IpAddr>().ok());
            } else if let Some(v) = w.strip_prefix("rport=") {
                port = v.parse::<u16>().ok();
            }
        }
        if let (Some(ip), Some(port)) = (ip, port)
            && is_usable(ip)
            && !out.contains(&(ip, port))
        {
            out.push((ip, port));
        }
    }
    out
}

/// How many sets of filters there are (see [`filter_set`]).
pub const FILTER_SETS: usize = 5;

/// The set a filter belongs to, from 1. Two sets may be installed at the same time, so their keys differ.
#[cfg_attr(not(windows), allow(dead_code))]
fn filter_set(spec: &FilterSpec) -> usize {
    match (spec.lifetime, spec.name.as_str()) {
        (Lifetime::Static, NAME_OFF) => 4,
        (Lifetime::Static, NAME_DNS_GUARD) => 5,
        (Lifetime::Static, _) => 1,
        (Lifetime::Persistent, _) => 2,
        (Lifetime::BootTime, _) => 3,
    }
}

/// The key of filter `index` of a set.
pub fn filter_key(set: usize, index: usize) -> u128 {
    FILTER_KEY_BASE | ((set as u128) << 16) | index as u128
}

/// The security descriptor of the [`Cond::Engine`] condition: only a token with the service's SID passes.
pub fn engine_sddl() -> String {
    format!("O:SYG:SYD:(A;;CC;;;{SERVICE_SID})")
}

#[cfg(windows)]
pub use self::sys::{
    apply, current_gateway, current_tun, dns_guard, flush, kernel_anchor, lifted_since_boot, persistent_installed,
    problems, release, remove_everything, renew_provider, set_persistent,
};

/// The Windows API side: one engine session per operation, one transaction per change.
#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Foundation::{
        FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
    };
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::Security::GetSecurityDescriptorLength;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
    use windows_sys::core::GUID;

    use super::*;
    use crate::windows_native as native;
    use crate::windows_plan::SERVICE_NAME;

    /// How long a transaction waits for another program's. The default is much longer.
    const TXN_WAIT_MS: u32 = 15_000;
    /// The interface type of Wintun adapters (IF_TYPE_PROP_VIRTUAL). No network card has it.
    const VIRTUAL_ADAPTER: u32 = 53;

    fn guid(v: u128) -> GUID {
        GUID::from_u128(v)
    }

    fn same(a: &GUID, b: &GUID) -> bool {
        (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
    }

    fn check(what: &str, code: u32) -> Result<()> {
        if code == 0 { Ok(()) } else { bail!("{what} failed (error {code:#010x})") }
    }

    /// Like [`check`], but `fine` is a success too.
    fn check_or(what: &str, code: u32, fine: i32) -> Result<()> {
        if code == fine as u32 { Ok(()) } else { check(what, code) }
    }

    /// An open session with BFE. A dynamic one takes its filters with it when it closes.
    struct Wfp(HANDLE);

    // The handle is used by one thread at a time (behind a lock or on the stack).
    unsafe impl Send for Wfp {}

    impl Drop for Wfp {
        fn drop(&mut self) {
            unsafe {
                FwpmEngineClose0(self.0);
            }
        }
    }

    impl Wfp {
        fn open(dynamic: bool) -> Result<Self> {
            let session = FWPM_SESSION0 {
                flags: if dynamic { FWPM_SESSION_FLAG_DYNAMIC } else { 0 },
                txnWaitTimeoutInMSec: TXN_WAIT_MS,
                ..Default::default()
            };
            let mut handle: HANDLE = null_mut();
            check("FwpmEngineOpen0", unsafe {
                FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle)
            })?;
            Ok(Self(handle))
        }

        /// Runs `change` in one transaction. Any error aborts it, so the filters stay as they were.
        fn transaction<T>(&self, change: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
            check("FwpmTransactionBegin0", unsafe { FwpmTransactionBegin0(self.0, 0) })?;
            match change(self) {
                Ok(v) => match check("FwpmTransactionCommit0", unsafe { FwpmTransactionCommit0(self.0) }) {
                    Ok(()) => Ok(v),
                    Err(e) => {
                        unsafe { FwpmTransactionAbort0(self.0) };
                        Err(e)
                    }
                },
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(self.0) };
                    Err(e)
                }
            }
        }

        /// The provider and the sublayer, persistent so that the persistent filters may refer to them.
        fn ensure_container(&self) -> Result<()> {
            self.add_container(Some(SERVICE_NAME))
        }

        /// `service`: BFE ignores the persistent filters of a provider when it starts, unless the provider names
        /// a Windows service that starts automatically.
        fn add_container(&self, service: Option<&str>) -> Result<()> {
            let mut name = native::wide("Veil");
            let mut text = native::wide("Veil kill switch");
            let display = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: text.as_mut_ptr() };
            let mut service = service.map(native::wide);
            let provider = FWPM_PROVIDER0 {
                providerKey: guid(PROVIDER_KEY),
                displayData: display,
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                serviceName: service.as_mut().map_or(null_mut(), |s| s.as_mut_ptr()),
                ..Default::default()
            };
            check_or(
                "FwpmProviderAdd0",
                unsafe { FwpmProviderAdd0(self.0, &provider, null_mut()) },
                FWP_E_ALREADY_EXISTS,
            )?;
            let mut key = guid(PROVIDER_KEY);
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: guid(SUBLAYER_KEY),
                displayData: display,
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey: &mut key,
                weight: u16::MAX,
                ..Default::default()
            };
            check_or(
                "FwpmSubLayerAdd0",
                unsafe { FwpmSubLayerAdd0(self.0, &sublayer, null_mut()) },
                FWP_E_ALREADY_EXISTS,
            )
        }

        fn remove_container(&self) -> Result<()> {
            let (sublayer, provider) = (guid(SUBLAYER_KEY), guid(PROVIDER_KEY));
            check_or(
                "FwpmSubLayerDeleteByKey0",
                unsafe { FwpmSubLayerDeleteByKey0(self.0, &sublayer) },
                FWP_E_SUBLAYER_NOT_FOUND,
            )?;
            check_or(
                "FwpmProviderDeleteByKey0",
                unsafe { FwpmProviderDeleteByKey0(self.0, &provider) },
                FWP_E_PROVIDER_NOT_FOUND,
            )
        }

        /// The service that the installed provider names (empty: none). `None` without a provider.
        fn provider_service(&self) -> Result<Option<String>> {
            let mut provider: *mut FWPM_PROVIDER0 = null_mut();
            let code = unsafe { FwpmProviderGetByKey0(self.0, &guid(PROVIDER_KEY), &mut provider) };
            if code == FWP_E_PROVIDER_NOT_FOUND as u32 {
                return Ok(None);
            }
            check("FwpmProviderGetByKey0", code)?;
            // SAFETY: BFE returned a valid provider, freed below.
            let service = unsafe { native::from_wide_ptr((*provider).serviceName) };
            unsafe { FwpmFreeMemory0((&raw mut provider).cast::<*mut c_void>()) };
            Ok(Some(service))
        }

        /// Every filter of Veil's provider, in all layers and with every lifetime.
        fn filters(&self) -> Result<Vec<Installed>> {
            let pages = self.pages()?;
            let installed = pages.iter().flat_map(Page::ours).map(|f| Installed {
                key: f.filterKey,
                flags: f.flags,
                line: unsafe { native::from_wide_ptr(f.displayData.description) },
            });
            Ok(installed.collect())
        }

        /// What BFE lists for Veil's provider, in its own memory.
        fn pages(&self) -> Result<Vec<Page>> {
            const PAGE: u32 = 256;
            let mut out = Vec::new();
            for layer in LAYERS {
                let mut provider = guid(PROVIDER_KEY);
                let template = FWPM_FILTER_ENUM_TEMPLATE0 {
                    providerKey: &mut provider,
                    layerKey: layer_guid(layer),
                    enumType: FWP_FILTER_ENUM_OVERLAPPING,
                    flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
                    actionMask: u32::MAX,
                    ..Default::default()
                };
                let mut cursor: HANDLE = null_mut();
                check("FwpmFilterCreateEnumHandle0", unsafe {
                    FwpmFilterCreateEnumHandle0(self.0, &template, &mut cursor)
                })?;
                let listed = loop {
                    let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
                    let mut count = 0u32;
                    if let Err(e) = check("FwpmFilterEnum0", unsafe {
                        FwpmFilterEnum0(self.0, cursor, PAGE, &mut entries, &mut count)
                    }) {
                        break Err(e);
                    }
                    if !entries.is_null() {
                        out.push(Page { entries, count: count as usize });
                    }
                    if count < PAGE {
                        break Ok(());
                    }
                };
                unsafe { FwpmFilterDestroyEnumHandle0(self.0, cursor) };
                listed?;
            }
            Ok(out)
        }

        fn delete(&self, f: &Installed) -> Result<()> {
            check_or(
                "FwpmFilterDeleteByKey0",
                unsafe { FwpmFilterDeleteByKey0(self.0, &f.key) },
                FWP_E_FILTER_NOT_FOUND,
            )
        }

        fn add(&self, specs: &[FilterSpec]) -> Result<()> {
            if specs.len() > MAX_FILTERS {
                bail!("too many filters ({})", specs.len());
            }
            let uses = |cond: Cond| specs.iter().any(|s| s.conds.contains(&cond));
            let programs = Programs {
                engine: if uses(Cond::Engine) { Some(Program::engine()?) } else { None },
                tailscaled: if uses(Cond::Tailscaled) { Some(Program::tailscaled()?) } else { None },
            };
            let mut next = [0usize; FILTER_SETS + 1];
            for spec in specs {
                let set = filter_set(spec);
                let key = filter_key(set, next[set]);
                next[set] += 1;
                self.add_one(spec, key, &programs).with_context(|| spec.line())?;
            }
            Ok(())
        }

        fn add_one(&self, spec: &FilterSpec, key: u128, programs: &Programs) -> Result<()> {
            let built = Conditions::build(spec, programs)?;
            let mut name = native::wide(&spec.name);
            let mut line = native::wide(&spec.line());
            let mut provider = guid(PROVIDER_KEY);
            let filter = FWPM_FILTER0 {
                filterKey: guid(key),
                displayData: FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: line.as_mut_ptr() },
                flags: match spec.lifetime {
                    Lifetime::Static => FWPM_FILTER_FLAG_NONE,
                    Lifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT,
                    Lifetime::BootTime => FWPM_FILTER_FLAG_BOOTTIME,
                },
                providerKey: &mut provider,
                layerKey: layer_guid(spec.layer),
                subLayerKey: guid(SUBLAYER_KEY),
                weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: spec.weight } },
                numFilterConditions: built.list.len() as u32,
                filterCondition: built.list.as_ptr().cast_mut(),
                action: FWPM_ACTION0 {
                    r#type: match spec.action {
                        Action::Permit => FWP_ACTION_PERMIT,
                        Action::Block => FWP_ACTION_BLOCK,
                    },
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut id = 0u64;
            check("FwpmFilterAdd0", unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), &mut id) })
        }
    }

    /// One answer of `FwpmFilterEnum0`.
    struct Page {
        entries: *mut *mut FWPM_FILTER0,
        count: usize,
    }

    impl Page {
        fn ours(&self) -> impl Iterator<Item = &FWPM_FILTER0> {
            // SAFETY: BFE returned `count` valid pointers, freed as one block with the page.
            (0..self.count).map(|i| unsafe { &**self.entries.add(i) }).filter(|f| {
                !f.providerKey.is_null() && same(unsafe { &*f.providerKey }, &guid(PROVIDER_KEY))
            })
        }
    }

    impl Drop for Page {
        fn drop(&mut self) {
            unsafe { FwpmFreeMemory0((&raw mut self.entries).cast::<*mut c_void>()) };
        }
    }

    /// A filter of ours as BFE holds it.
    struct Installed {
        key: GUID,
        flags: u32,
        line: String,
    }

    impl Installed {
        fn is_boot_copy(&self) -> bool {
            self.flags & (FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME) != 0
        }

        fn is_off(&self) -> bool {
            !self.is_boot_copy() && self.line.starts_with(NAME_OFF)
        }

        fn is_guard(&self) -> bool {
            self.line.starts_with(NAME_DNS_GUARD)
        }

        /// Part of a running block.
        fn is_block(&self) -> bool {
            !self.is_boot_copy() && !self.is_off() && !self.is_guard()
        }
    }

    fn layer_guid(l: Layer) -> GUID {
        match l {
            Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            Layer::ForwardV4 => FWPM_LAYER_IPFORWARD_V4,
            Layer::ForwardV6 => FWPM_LAYER_IPFORWARD_V6,
        }
    }

    /// A program that a filter names: its executable and who has to run it.
    struct Program {
        app_id: *mut FWP_BYTE_BLOB,
        sd: native::SecurityAttributes,
    }

    /// What [`Cond::Engine`] and [`Cond::Tailscaled`] compare with.
    #[derive(Default)]
    struct Programs {
        engine: Option<Program>,
        tailscaled: Option<Program>,
    }

    /// The executable of Tailscale's service. Only administrators can write to this folder.
    fn tailscaled_path() -> std::path::PathBuf {
        let programs = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
        std::path::Path::new(&programs).join(r"Tailscale\tailscaled.exe")
    }

    impl Program {
        fn engine() -> Result<Self> {
            let exe = std::env::current_exe().context("cannot find the helper's own path")?;
            Self::new(&exe, &engine_sddl())
        }

        fn tailscaled() -> Result<Self> {
            Self::new(&tailscaled_path(), TAILSCALED_SDDL)
        }

        fn new(exe: &std::path::Path, sddl: &str) -> Result<Self> {
            let path = native::wide(&exe.to_string_lossy());
            let sd = native::security_from_sddl(sddl)?;
            let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
            check("FwpmGetAppIdFromFileName0", unsafe {
                FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id)
            })?;
            Ok(Self { app_id, sd })
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            unsafe { FwpmFreeMemory0((&raw mut self.app_id).cast::<*mut c_void>()) };
        }
    }

    /// The conditions of one filter with the memory they point to. The boxes keep their addresses when a list
    /// grows, which is why they are there.
    #[allow(clippy::vec_box)]
    #[derive(Default)]
    struct Conditions {
        list: Vec<FWPM_FILTER_CONDITION0>,
        _u64s: Vec<Box<u64>>,
        _v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
        _v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
        _blobs: Vec<Box<FWP_BYTE_BLOB>>,
    }

    impl Conditions {
        fn build(spec: &FilterSpec, programs: &Programs) -> Result<Self> {
            let mut c = Self::default();
            let forward = spec.layer.is_forward();
            for cond in &spec.conds {
                match *cond {
                    Cond::Loopback => c.push(
                        FWPM_CONDITION_FLAGS,
                        FWP_MATCH_FLAGS_ALL_SET,
                        FWP_UINT32,
                        FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
                    ),
                    Cond::Protocol(p) => c.push(
                        FWPM_CONDITION_IP_PROTOCOL,
                        FWP_MATCH_EQUAL,
                        FWP_UINT8,
                        FWP_CONDITION_VALUE0_0 { uint8: p },
                    ),
                    Cond::RemotePort(p) => c.port(FWPM_CONDITION_IP_REMOTE_PORT, p),
                    Cond::LocalPort(p) => c.port(FWPM_CONDITION_IP_LOCAL_PORT, p),
                    Cond::IcmpType(t) => c.port(FWPM_CONDITION_IP_LOCAL_PORT, u16::from(t)),
                    Cond::Remote(ip, prefix) if forward => c.addr(FWPM_CONDITION_IP_DESTINATION_ADDRESS, ip, prefix),
                    Cond::Remote(ip, prefix) => c.addr(FWPM_CONDITION_IP_REMOTE_ADDRESS, ip, prefix),
                    Cond::Local(ip, prefix) => c.addr(FWPM_CONDITION_IP_LOCAL_ADDRESS, ip, prefix),
                    Cond::Tun(luid) => {
                        let field =
                            if forward { FWPM_CONDITION_IP_FORWARD_INTERFACE } else { FWPM_CONDITION_IP_LOCAL_INTERFACE };
                        let mut value = Box::new(luid);
                        let ptr: *mut u64 = &mut *value;
                        c._u64s.push(value);
                        c.push(field, FWP_MATCH_EQUAL, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: ptr });
                    }
                    Cond::VirtualAdapter => c.push(
                        FWPM_CONDITION_INTERFACE_TYPE,
                        FWP_MATCH_EQUAL,
                        FWP_UINT32,
                        FWP_CONDITION_VALUE0_0 { uint32: VIRTUAL_ADAPTER },
                    ),
                    Cond::Engine | Cond::Tailscaled => {
                        let of = if *cond == Cond::Engine { &programs.engine } else { &programs.tailscaled };
                        let id = of.as_ref().context("unknown program")?;
                        c.push(
                            FWPM_CONDITION_ALE_APP_ID,
                            FWP_MATCH_EQUAL,
                            FWP_BYTE_BLOB_TYPE,
                            FWP_CONDITION_VALUE0_0 { byteBlob: id.app_id },
                        );
                        let sd = id.sd.attrs.lpSecurityDescriptor;
                        let mut blob = Box::new(FWP_BYTE_BLOB {
                            size: unsafe { GetSecurityDescriptorLength(sd) },
                            data: sd.cast(),
                        });
                        let ptr: *mut FWP_BYTE_BLOB = &mut *blob;
                        c._blobs.push(blob);
                        c.push(
                            FWPM_CONDITION_ALE_USER_ID,
                            FWP_MATCH_EQUAL,
                            FWP_SECURITY_DESCRIPTOR_TYPE,
                            FWP_CONDITION_VALUE0_0 { sd: ptr },
                        );
                    }
                }
            }
            Ok(c)
        }

        fn push(&mut self, field: GUID, how: FWP_MATCH_TYPE, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) {
            self.list.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: how,
                conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
            });
        }

        fn port(&mut self, field: GUID, port: u16) {
            self.push(field, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: port });
        }

        fn addr(&mut self, field: GUID, ip: IpAddr, prefix: u8) {
            match ip {
                IpAddr::V4(v4) => {
                    let mut value = Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(v4), mask: v4_mask(prefix) });
                    let ptr: *mut FWP_V4_ADDR_AND_MASK = &mut *value;
                    self._v4.push(value);
                    self.push(field, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: ptr });
                }
                IpAddr::V6(v6) => {
                    let mut value = Box::new(FWP_V6_ADDR_AND_MASK { addr: v6.octets(), prefixLength: prefix });
                    let ptr: *mut FWP_V6_ADDR_AND_MASK = &mut *value;
                    self._v6.push(value);
                    self.push(field, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: ptr });
                }
            }
        }
    }

    /// The LUID of the TUN adapter now, or None when there is none.
    fn tun_luid(phase: &Phase) -> Option<u64> {
        match phase {
            Phase::Session { tun } if tun == TUN_ALIAS => veil_sysproxy::interface_luid(tun).ok(),
            _ => None,
        }
    }

    fn block_text(filters: &[Installed]) -> String {
        join_lines(filters.iter().filter(|f| f.is_block()).map(|f| f.line.clone()).collect())
    }

    /// Puts `next` in place in one transaction, then reads the block back as the watchdog's reference.
    /// Open connections need no flushing: WFP checks each of them again after a change of the filters.
    pub fn apply(token: Option<String>, mut next: Engaged, _action: &StateAction) -> Applied {
        let mut specs = render_wfp(&next, tun_luid(&next.phase));
        if matches!(next.phase, Phase::Session { .. }) && tailscaled_path().is_file() {
            specs.extend(render_tailscaled());
        }
        let done = (|| -> Result<String> {
            let wfp = Wfp::open(false)?;
            wfp.transaction(|w| {
                w.ensure_container()?;
                for f in w.filters()?.iter().filter(|f| f.is_block() || f.is_off()) {
                    w.delete(f)?;
                }
                w.add(&specs)
            })?;
            Ok(block_text(&wfp.filters()?))
        })();
        match done {
            Ok(loaded) if loaded == canonical(&specs) => {
                next.loaded = loaded;
                Applied { token, rules: Some(next), error: None }
            }
            Ok(_) => Applied {
                token,
                rules: Some(next),
                error: Some(anyhow::anyhow!("the filters read back differ from the ones that were set")),
            },
            Err(e) => Applied { token, rules: None, error: Some(e) },
        }
    }

    /// What is wrong with the block, read without changing anything.
    pub fn problems(block: &Engaged) -> Result<Vec<&'static str>> {
        let text = block_text(&Wfp::open(false)?.filters()?);
        let mut found = Vec::new();
        if text.is_empty() {
            found.push("filters missing");
        } else if text != block.loaded {
            found.push("filters changed");
        }
        // The adapter was made anew: the old LUID lets nothing through.
        if let Some(luid) = tun_luid(&block.phase)
            && !block.loaded.contains(&Cond::Tun(luid).text())
        {
            found.push("the TUN adapter changed");
        }
        Ok(found)
    }

    /// Off: removes the running block. With "block after reboot" armed, covers its filters until the restart.
    pub fn flush() -> Result<()> {
        Wfp::open(false)?.transaction(|w| {
            let filters = w.filters()?;
            for f in filters.iter().filter(|f| f.is_block() || f.is_off()) {
                w.delete(f)?;
            }
            if filters.iter().any(Installed::is_boot_copy) { w.add(&render_off()) } else { Ok(()) }
        })
    }

    /// The running block as text, empty when there is none (or BFE cannot say).
    pub fn kernel_anchor() -> String {
        match Wfp::open(false).and_then(|w| w.filters()) {
            Ok(f) => block_text(&f),
            Err(e) => {
                tracing::error!("kill switch: cannot read the filters: {e:#}");
                String::new()
            }
        }
    }

    /// The block was turned off since the last restart while "block after reboot" is armed: a helper that
    /// starts again must not bring the boot block back.
    pub fn lifted_since_boot() -> bool {
        Wfp::open(false).and_then(|w| w.filters()).is_ok_and(|f| f.iter().any(Installed::is_off))
    }

    /// Arms "block after reboot" for `servers`, or disarms it (None), in one transaction. What passes now
    /// does not change: with no running block the new filters are covered at once.
    pub fn set_persistent(servers: Option<&[(IpAddr, u16)]>) -> Result<()> {
        let change = |with_boot_time: bool| {
            Wfp::open(false)?.transaction(|w| {
                let filters = w.filters()?;
                let blocked = filters.iter().any(Installed::is_block);
                for f in filters.iter().filter(|f| f.is_boot_copy() || f.is_off()) {
                    w.delete(f)?;
                }
                let Some(servers) = servers else { return Ok(()) };
                w.ensure_container()?;
                if !blocked {
                    w.add(&render_off())?;
                }
                let mut specs = render_persistent(servers);
                specs.retain(|s| with_boot_time || s.lifetime != Lifetime::BootTime);
                w.add(&specs)
            })
        };
        match change(true) {
            Err(e) if servers.is_some() => {
                // The persistent copy alone blocks from the start of BFE, before any program runs.
                tracing::error!("kill switch: no boot-time filters ({e:#}); arming the persistent ones only");
                change(false)?;
            }
            r => r?,
        }
        // Read back what BFE keeps: a block after reboot that is not there must not be reported as armed.
        let filters = Wfp::open(false)?.filters()?;
        let count = |flag: u32| filters.iter().filter(|f| f.flags & flag != 0).count();
        let (persistent, boot) = (count(FWPM_FILTER_FLAG_PERSISTENT), count(FWPM_FILTER_FLAG_BOOTTIME));
        let disabled = count(FWPM_FILTER_FLAG_DISABLED);
        tracing::info!(
            "kill switch: block after reboot has {persistent} persistent and {boot} boot-time filters, {disabled} disabled"
        );
        let wanted = servers.map_or(0, |s| render_persistent(s).len() / 2);
        if persistent != wanted {
            bail!("{persistent} filters of the block after reboot are installed, not {wanted}");
        }
        Ok(())
    }

    /// At the start of the helper: the first test builds registered a provider without a service, whose
    /// "block after reboot" ended when BFE started. Replaces such a provider in one transaction and puts every
    /// filter back as it was. Returns whether there was one.
    pub fn renew_provider() -> Result<bool> {
        const LIFETIME: u32 = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_BOOTTIME;
        let wfp = Wfp::open(false)?;
        if wfp.provider_service()?.is_none_or(|s| s == SERVICE_NAME) {
            return Ok(false);
        }
        wfp.transaction(|w| {
            let pages = w.pages()?;
            for f in pages.iter().flat_map(Page::ours) {
                check("FwpmFilterDeleteByKey0", unsafe { FwpmFilterDeleteByKey0(w.0, &f.filterKey) })?;
            }
            w.remove_container()?;
            w.ensure_container()?;
            for f in pages.iter().flat_map(Page::ours) {
                let copy = FWPM_FILTER0 {
                    flags: f.flags & LIFETIME,
                    filterId: 0,
                    effectiveWeight: Default::default(),
                    ..*f
                };
                let mut id = 0u64;
                check("FwpmFilterAdd0", unsafe { FwpmFilterAdd0(w.0, &copy, null_mut(), &mut id) })?;
            }
            Ok(true)
        })
    }

    /// Whether filters of "block after reboot" are installed.
    pub fn persistent_installed() -> Result<bool> {
        Ok(Wfp::open(false)?.filters()?.iter().any(Installed::is_boot_copy))
    }

    /// Removes everything Veil has in WFP: every filter, the sublayer and the provider. For the uninstaller and
    /// the rescue command. Fails unless nothing is left.
    pub fn remove_everything() -> Result<()> {
        let wfp = Wfp::open(false)?;
        wfp.transaction(|w| {
            for f in w.filters()?.iter() {
                w.delete(f)?;
            }
            w.remove_container()
        })?;
        match wfp.filters()?.len() {
            0 => Ok(()),
            n => bail!("{n} kill switch filters are still installed"),
        }
    }

    /// The engine's TUN device, when it has the name the rules may use and exists.
    pub fn current_tun(engine_tun: &str) -> Option<String> {
        (engine_tun == TUN_ALIAS && veil_sysproxy::interface_luid(engine_tun).is_ok()).then(|| engine_tun.to_string())
    }

    /// The physical IPv4 gateway (the lookup skips the TUN adapter).
    pub fn current_gateway() -> Option<Ipv4Addr> {
        match veil_sysproxy::default_gateway().ok()? {
            IpAddr::V4(gw) => Some(gw),
            IpAddr::V6(_) => None,
        }
    }

    /// WFP takes no reference for a block.
    pub fn release(_token: String) {}

    /// The session that holds the DNS guard. Its filters go when it closes, and with the process.
    static DNS_GUARD: Mutex<Option<Wfp>> = Mutex::new(None);

    /// Keeps DNS inside the tunnel while a TUN runs without the kill switch (`Some`), or stops doing so.
    pub fn dns_guard(engine_tun: Option<&str>) -> Result<()> {
        let mut held = DNS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        *held = None;
        let Some(tun) = engine_tun else { return Ok(()) };
        if tun != TUN_ALIAS {
            bail!("unexpected TUN name {tun:?}");
        }
        let luid = veil_sysproxy::interface_luid(tun)?;
        let wfp = Wfp::open(false)?;
        wfp.transaction(Wfp::ensure_container)?;
        drop(wfp);
        let wfp = Wfp::open(true)?;
        wfp.transaction(|w| w.add(&render_dns_guard(luid)))?;
        *held = Some(wfp);
        Ok(())
    }

    fn v4_mask(prefix: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn masks() {
            assert_eq!(v4_mask(0), 0);
            assert_eq!(v4_mask(4), 0xF000_0000);
            assert_eq!(v4_mask(12), 0xFFF0_0000);
            assert_eq!(v4_mask(32), u32::MAX);
        }

        #[test]
        fn conditions_carry_the_values_wfp_expects() {
            let spec = render_wfp(
                &Engaged::new(Phase::Boot, vec![("203.0.113.7".parse().unwrap(), 443)], None, Vec::new()),
                None,
            )
            .into_iter()
            .find(|f| f.name == NAME_SERVER)
            .unwrap();
            let c = Conditions::build(&spec, &Programs::default()).unwrap();
            assert_eq!(c.list.len(), 4);
            let fields = [
                FWPM_CONDITION_IP_PROTOCOL,
                FWPM_CONDITION_IP_PROTOCOL,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWPM_CONDITION_IP_REMOTE_PORT,
            ];
            assert!(c.list.iter().zip(&fields).all(|(c, f)| same(&c.fieldKey, f)));
            unsafe {
                assert_eq!(c.list[0].conditionValue.Anonymous.uint8, TCP);
                assert_eq!(c.list[1].conditionValue.Anonymous.uint8, UDP);
                let addr = &*c.list[2].conditionValue.Anonymous.v4AddrMask;
                assert_eq!((addr.addr, addr.mask), (0xCB00_7107, u32::MAX));
                assert_eq!(c.list[3].conditionValue.Anonymous.uint16, 443);
            }
        }

        #[test]
        fn the_forward_layer_matches_the_destination_and_the_outgoing_interface() {
            let spec = FilterSpec::new(
                Layer::ForwardV4,
                1,
                Action::Permit,
                "t",
                vec![host("10.0.0.1".parse().unwrap()), Cond::Tun(7)],
            );
            let c = Conditions::build(&spec, &Programs::default()).unwrap();
            assert!(same(&c.list[0].fieldKey, &FWPM_CONDITION_IP_DESTINATION_ADDRESS));
            assert!(same(&c.list[1].fieldKey, &FWPM_CONDITION_IP_FORWARD_INTERFACE));
            assert_eq!(unsafe { *c.list[1].conditionValue.Anonymous.uint64 }, 7);
        }

        /// Needs administrator rights and changes the filters of this computer: CI runs it.
        #[test]
        #[ignore = "changes the filters of this computer"]
        fn live_a_provider_without_a_service_is_replaced() {
            remove_everything().unwrap();
            let wfp = Wfp::open(false).unwrap();
            assert_eq!(wfp.provider_service().unwrap(), None);
            assert!(!renew_provider().unwrap());
            wfp.transaction(|w| w.add_container(None)).unwrap();
            set_persistent(Some(&[("203.0.113.7".parse().unwrap(), 443)])).unwrap();
            let list = || {
                let installed = wfp.filters().unwrap();
                let mut lines: Vec<_> = installed
                    .iter()
                    .map(|f| (f.line.clone(), f.is_boot_copy(), f.flags & FWPM_FILTER_FLAG_BOOTTIME))
                    .collect();
                lines.sort();
                lines
            };
            let before = list();
            assert!(before.len() > 40, "{before:?}");
            assert_eq!(wfp.provider_service().unwrap().as_deref(), Some(""));
            assert!(renew_provider().unwrap());
            assert_eq!(wfp.provider_service().unwrap().as_deref(), Some(SERVICE_NAME));
            assert_eq!(list(), before);
            assert!(!renew_provider().unwrap());
            remove_everything().unwrap();
            assert_eq!(wfp.provider_service().unwrap(), None);
        }

        #[test]
        fn the_engine_needs_its_identity() {
            let spec = FilterSpec::new(Layer::ConnectV4, 1, Action::Permit, "t", vec![Cond::Engine]);
            assert!(Conditions::build(&spec, &Programs::default()).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = "203.0.113.7";
    const V6: &str = "2001:db8::7";
    const LUID: u64 = 1688849860263936;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn servers() -> Vec<(IpAddr, u16)> {
        vec![(ip(V4), 443), (ip(V6), 443)]
    }

    fn session() -> Engaged {
        Engaged::new(
            Phase::Session { tun: TUN_ALIAS.into() },
            servers(),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Vec::new(),
        )
    }

    fn held(github: Vec<IpAddr>) -> Engaged {
        Engaged::new(Phase::Held, servers(), None, github)
    }

    fn boot(servers: Vec<(IpAddr, u16)>) -> Engaged {
        Engaged::new(Phase::Boot, servers, None, Vec::new())
    }

    /// The lines of the parts every phase shares, for the servers above and no gateway.
    const COMMON: &[&str] = &[
        "veil:dhcp permit accept4 w=11 proto=17 lport=68 rport=67",
        "veil:dhcp permit connect4 w=11 proto=17 lport=68 rport=67 remote=255.255.255.255/32",
        "veil:lan permit accept4 w=11 local=224.0.0.0/4",
        "veil:lan permit accept4 w=11 remote=10.0.0.0/8 remote=172.16.0.0/12 remote=192.168.0.0/16 remote=169.254.0.0/16",
        "veil:lan permit accept6 w=11 local=ff00::/8",
        "veil:lan permit accept6 w=11 remote=fe80::/10",
        "veil:lan permit connect4 w=11 remote=10.0.0.0/8 remote=172.16.0.0/12 remote=192.168.0.0/16 remote=169.254.0.0/16 remote=224.0.0.0/4",
        "veil:lan permit connect6 w=11 remote=fe80::/10 remote=ff00::/8",
        "veil:lan permit forward4 w=11 remote=10.0.0.0/8 remote=172.16.0.0/12 remote=192.168.0.0/16 remote=169.254.0.0/16 remote=224.0.0.0/4",
        "veil:lan permit forward6 w=11 remote=fe80::/10 remote=ff00::/8",
        "veil:lo permit accept4 w=13 loopback",
        "veil:lo permit accept6 w=13 loopback",
        "veil:lo permit connect4 w=13 loopback",
        "veil:lo permit connect6 w=13 loopback",
        "veil:nd permit accept6 w=11 proto=58 icmp=134 icmp=135 icmp=136 icmp=137",
        "veil:nd permit connect6 w=11 proto=58 icmp=133 icmp=135 icmp=136",
    ];
    const SERVERS: &[&str] = &[
        "veil:server permit connect4 w=11 proto=6 proto=17 remote=203.0.113.7/32 rport=443",
        "veil:server permit connect6 w=11 proto=6 proto=17 remote=2001:db8::7/128 rport=443",
    ];

    fn blocks(phase: &str) -> Vec<String> {
        LAYERS.iter().map(|l| format!("veil:{phase} block {} w=10", l.name())).collect()
    }

    fn expect(parts: &[&[&str]], phase: &str) -> String {
        let mut lines: Vec<String> = parts.iter().flat_map(|p| p.iter().map(|l| l.to_string())).collect();
        lines.extend(blocks(phase));
        join_lines(lines)
    }

    #[test]
    fn session_matches_the_golden_text() {
        let extra = [
            "veil:dhcp permit connect4 w=11 proto=17 lport=68 rport=67 remote=192.168.1.1/32",
            "veil:tun permit accept4 w=13 tun=1688849860263936",
            "veil:tun permit accept6 w=13 tun=1688849860263936",
            "veil:tun permit connect4 w=13 tun=1688849860263936",
            "veil:tun permit connect6 w=13 tun=1688849860263936",
            "veil:tun permit forward4 w=13 tun=1688849860263936",
            "veil:tun permit forward6 w=13 tun=1688849860263936",
            "veil:engine permit connect4 w=13 engine",
            "veil:engine permit connect6 w=13 engine",
            "veil:dns block connect4 w=12 rport=53",
            "veil:dns block connect6 w=12 rport=53",
            "veil:tailscale permit accept4 w=11 local=100.64.0.0/10 remote=100.64.0.0/10 virtual",
            "veil:tailscale permit accept6 w=11 local=fd7a:115c:a1e0::/48 remote=fd7a:115c:a1e0::/48 virtual",
            "veil:tailscale permit connect4 w=11 local=100.64.0.0/10 remote=100.64.0.0/10 virtual",
            "veil:tailscale permit connect6 w=11 local=fd7a:115c:a1e0::/48 remote=fd7a:115c:a1e0::/48 virtual",
        ];
        assert_eq!(canonical(&render_wfp(&session(), Some(LUID))), expect(&[COMMON, SERVERS, &extra], "session"));
    }

    #[test]
    fn held_matches_the_golden_text() {
        let dns = [
            "veil:engine-dns permit connect4 w=13 engine proto=6 proto=17 rport=53",
            "veil:engine-dns permit connect6 w=13 engine proto=6 proto=17 rport=53",
        ];
        assert_eq!(canonical(&render_wfp(&held(Vec::new()), None)), expect(&[COMMON, SERVERS, &dns], "held"));
        let github = [
            "veil:github permit connect4 w=13 engine proto=6 remote=140.82.112.3/32 rport=443",
            "veil:github permit connect6 w=13 engine proto=6 remote=2606:50c0::1/128 rport=443",
        ];
        let e = held(vec![ip("140.82.112.3"), ip("2606:50c0::1")]);
        assert_eq!(canonical(&render_wfp(&e, None)), expect(&[COMMON, SERVERS, &dns, &github], "held"));
    }

    #[test]
    fn boot_matches_the_golden_text_with_and_without_servers() {
        // The engine's question to its own resolver is the only thing Boot adds.
        let probe = ["veil:probe permit connect4 w=13 engine proto=17 remote=198.18.0.2/32 rport=53"];
        assert_eq!(canonical(&render_wfp(&boot(servers()), None)), expect(&[COMMON, SERVERS, &probe], "boot"));
        // A corrupt cache: no server at all.
        assert_eq!(canonical(&render_wfp(&boot(Vec::new()), None)), expect(&[COMMON, &probe], "boot"));
    }

    #[test]
    fn every_layer_of_every_phase_ends_in_a_block() {
        for (e, luid) in [(session(), Some(LUID)), (held(vec![ip("140.82.112.3")]), None), (boot(servers()), None)] {
            let f = render_wfp(&e, luid);
            for layer in LAYERS {
                let lowest = f.iter().filter(|s| s.layer == layer).min_by_key(|s| s.weight).unwrap();
                assert_eq!((lowest.action, lowest.weight), (Action::Block, W_BLOCK));
                assert!(lowest.conds.is_empty(), "{}", lowest.line());
                assert_eq!(lowest.name, format!("veil:{}", e.phase.name()));
            }
            // A permit without a condition would open a layer.
            assert!(f.iter().all(|s| s.action == Action::Block || !s.conds.is_empty()));
            assert!(f.iter().all(|s| s.weight >= W_BLOCK && s.lifetime == Lifetime::Static));
        }
    }

    #[test]
    fn exemptions_belong_to_their_phase() {
        let has = |e: &Engaged, name: &str| render_wfp(e, Some(LUID)).iter().any(|f| f.name == name);
        let (s, h, b) = (session(), held(vec![ip("140.82.112.3")]), boot(servers()));
        for (name, in_session, in_held, in_boot) in [
            ("veil:tun", true, false, false),
            ("veil:engine", true, false, false),
            ("veil:dns", true, false, false),
            ("veil:engine-dns", false, true, false),
            ("veil:github", false, true, false),
            ("veil:probe", false, false, true),
            ("veil:tailscale", true, false, false),
        ] {
            assert_eq!((has(&s, name), has(&h, name), has(&b, name)), (in_session, in_held, in_boot), "{name}");
        }
    }

    #[test]
    fn dns_to_the_router_is_blocked_only_for_others() {
        let f = render_wfp(&session(), Some(LUID));
        let weight = |name: &str| f.iter().find(|s| s.name == name).unwrap().weight;
        // Above the local network and the server, below the TUN, loopback and the helper.
        assert!(weight("veil:dns") > weight("veil:lan"));
        assert!(weight("veil:dns") > weight(NAME_SERVER));
        for name in ["veil:tun", "veil:lo", "veil:engine"] {
            assert!(weight(name) > weight("veil:dns"), "{name}");
        }
    }

    #[test]
    fn tailscale_keeps_to_its_addresses_and_its_dns_stays_closed() {
        let ranges = [format!("{}/{}", TAILNET_V4.0, TAILNET_V4.1), format!("{}/{}", TAILNET_V6.0, TAILNET_V6.1)];
        assert_eq!(ranges, [TAILSCALE_V4, TAILSCALE_V6]);
        for f in tailscale().iter().chain(&render_tailscaled()) {
            assert_eq!((f.action, f.lifetime), (Action::Permit, Lifetime::Static));
            assert!(f.weight < W_DNS_BLOCK && f.weight > W_BLOCK, "{}", f.line());
        }
        assert!(tailscale().iter().all(|f| f.conds.contains(&Cond::VirtualAdapter) && f.conds.len() == 3));
        assert!(render_tailscaled().iter().all(|f| f.conds == [Cond::Tailscaled]));
        assert_eq!(render_tailscaled().iter().map(filter_set).max(), Some(1), "removed with the block");
    }

    #[test]
    fn a_missing_or_foreign_tun_gets_no_rules() {
        assert!(render_wfp(&session(), None).iter().all(|f| f.name != "veil:tun"));
        let foreign = Engaged::new(Phase::Session { tun: "Ethernet".into() }, servers(), None, Vec::new());
        assert!(render_wfp(&foreign, Some(LUID)).iter().all(|f| f.name != "veil:tun"));
    }

    #[test]
    fn the_persistent_set_is_the_boot_block_below_every_running_block() {
        let f = render_persistent(&servers());
        for lifetime in [Lifetime::Persistent, Lifetime::BootTime] {
            let set: Vec<&FilterSpec> = f.iter().filter(|s| s.lifetime == lifetime).collect();
            assert_eq!(set.len(), COMMON.len() + SERVERS.len() + LAYERS.len());
            // Before the helper runs nothing is exempt but the common part and the servers.
            assert!(set.iter().all(|s| !s.conds.contains(&Cond::Engine)));
            for layer in LAYERS {
                let lowest = set.iter().filter(|s| s.layer == layer).min_by_key(|s| s.weight).unwrap();
                assert_eq!(lowest.action, Action::Block);
                assert!(set.iter().all(|s| s.action == Action::Permit || s.weight == lowest.weight));
            }
        }
        assert!(f.iter().all(|s| s.weight < W_BLOCK));
        assert!(f.iter().all(|s| s.lifetime != Lifetime::Static));
        // The boot-time copy never outranks the persistent one.
        let top_boot = f.iter().filter(|s| s.lifetime == Lifetime::BootTime).map(|s| s.weight).max().unwrap();
        let low_pers = f.iter().filter(|s| s.lifetime == Lifetime::Persistent).map(|s| s.weight).min().unwrap();
        assert!(top_boot < low_pers);
    }

    #[test]
    fn off_covers_every_layer_and_is_not_persistent() {
        let f = render_off();
        assert_eq!(f.iter().map(|s| s.layer).collect::<Vec<_>>(), LAYERS);
        assert!(f.iter().all(|s| s.action == Action::Permit && s.weight == W_OFF && s.lifetime == Lifetime::Static));
    }

    #[test]
    fn the_dns_guard_only_touches_dns() {
        let f = render_dns_guard(LUID);
        for s in f.iter().filter(|s| s.action == Action::Block) {
            assert_eq!(s.conds, [Cond::RemotePort(53)]);
        }
        assert_eq!(f.iter().filter(|s| s.action == Action::Block).count(), 2);
        assert!(f.iter().filter(|s| s.action == Action::Permit).all(|s| s.weight > W_DNS_BLOCK));
    }

    #[test]
    fn servers_and_phase_are_read_back() {
        let text = canonical(&render_wfp(&session(), Some(LUID)));
        assert_eq!(servers_in_wfp(&text), servers());
        assert_eq!(adopted_phase(&text), Phase::Held);
        assert_eq!(adopted_phase(&canonical(&render_wfp(&boot(servers()), None))), Phase::Boot);
        // Addresses from the TUN's own range are refused, and other lines name no server.
        assert!(servers_in_wfp("veil:server permit connect4 w=11 remote=198.18.0.9/32 rport=443\n").is_empty());
        assert!(servers_in_wfp("veil:github permit connect4 w=13 engine remote=140.82.112.3/32 rport=443\n").is_empty());
    }

    #[test]
    fn filter_keys_are_distinct_and_carry_set_and_index() {
        let mut seen = std::collections::BTreeSet::new();
        for set in 1..=FILTER_SETS {
            for i in 0..MAX_FILTERS {
                assert!(seen.insert(filter_key(set, i)));
            }
        }
        assert_eq!(filter_key(1, 0), 0x5e1f0000_7665_696c_a000_000000010000);
        assert_eq!(filter_key(4, 5), 0x5e1f0000_7665_696c_a000_000000040005);
        // Sets that can be installed together have different numbers.
        let set = |f: Vec<FilterSpec>| f.iter().map(filter_set).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(set(render_wfp(&session(), Some(LUID))), [1].into());
        assert_eq!(set(render_persistent(&servers())), [2, 3].into());
        assert_eq!(set(render_off()), [4].into());
        assert_eq!(set(render_dns_guard(LUID)), [5].into());
        // Room for many addresses.
        let many: Vec<(IpAddr, u16)> = (1..=200u8).map(|i| (IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)), 443)).collect();
        assert!(render_persistent(&many).len() < MAX_FILTERS);
    }

    /// The rescue script deletes by key, without this code: its keys must be these.
    #[test]
    fn the_rescue_script_knows_every_key() {
        // A Windows checkout may turn the line ends into CRLF.
        let script = include_str!("../../../../app/windows-kit/veil-rescue.ps1").replace("\r\n", "\n");
        let guid = |v: u128| {
            let h = format!("{v:032x}");
            format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
        };
        assert!(script.contains(&format!("'{}'", guid(PROVIDER_KEY))));
        assert!(script.contains(&format!("'{}'", guid(SUBLAYER_KEY))));
        assert_eq!(FILTER_KEY_BASE & 0xffff_ffff_ffff, 0, "the script fills in the last twelve digits");
        assert!(script.contains(&format!("'{}{{0:x12}}'", &guid(FILTER_KEY_BASE)[..24])));
        assert!(script.contains(&format!("$filterSets = {FILTER_SETS}\n")));
        assert!(script.contains(&format!("$maxFilters = {MAX_FILTERS}\n")));
    }

    #[test]
    fn the_engine_descriptor_names_the_service_only() {
        assert_eq!(engine_sddl(), format!("O:SYG:SYD:(A;;CC;;;{SERVICE_SID})"));
        // The SID follows from the service name (SHA-1 of its upper-case UTF-16 text), checked outside.
        assert_eq!(crate::LABEL, "dev.veil.helper");
    }
}
