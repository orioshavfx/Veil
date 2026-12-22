//! The helper's request handler and state machine, shared by the Unix daemon (`daemon_unix.rs`, macOS and
//! Linux) and the Windows service (`daemon_windows.rs`). Those own the transport, the check of who is
//! asking, and the files ([`Host`]); everything that decides about the engine and the kill switch is here.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::{Mutex, MutexGuard};
use veil_config::ServerConfig;
use veil_engine::tun::TunOptions;
use veil_engine::{Engine, EngineConfig};

use crate::github;
use crate::killswitch::{self, BootPlan, Engaged, PersistFile, Persisted, Phase, StateAction};
use crate::{Request, Response, Status, TunRoutes, VERSION};

/// The helper's state. The kill switch part follows the lifecycle in killswitch/mod.rs.
#[derive(Default)]
pub struct State {
    binary_hash: String,
    engine: Option<Engine>,
    watcher: Option<tokio::task::JoinHandle<()>>,
    /// The rules pf holds for the kill switch, or None while the block is off. Only an explicit
    /// Stop (or a Start without the kill switch) clears it.
    block: Option<Engaged>,
    /// The pf reference held while the block is engaged. Released when the block is lifted.
    pf_token: Option<String>,
    /// The physical gateway, kept for the DHCP rule while a TUN holds the default route.
    gateway: Option<Ipv4Addr>,
    /// The last usable endpoints of a server. Used when resolution fails, which it does once the
    /// block is on: then DNS is blocked for the helper too.
    server_cache: Option<ServerCache>,
    /// How many times the watchdog had to repair pf.
    pf_repairs: u32,
    /// GitHub direct downloads are on (see `Request::GithubDirect`).
    github_on: bool,
    /// The GitHub addresses allowed while the block is Held.
    github_ips: Vec<IpAddr>,
    /// "Block after reboot" is armed: killswitch.json exists and was accepted.
    persist_armed: bool,
    /// The addresses the engine dials (what `Status.endpoints` reports). Empty without the kill switch.
    endpoints: Vec<(IpAddr, u16)>,
    /// Where `endpoints` came from.
    endpoints_source: Source,
    /// Why the source is not fresh: the resolver's error, while the source is `Cached`.
    resolve_error: Option<String>,
    /// The one-time re-resolution after a start from Boot (see `settle_after_boot`).
    settle: Option<tokio::task::JoinHandle<()>>,
}

struct ServerCache {
    host: String,
    port: u16,
    endpoints: Vec<(IpAddr, u16)>,
}

/// Where the endpoints of a session came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Source {
    /// Resolved just now, over the physical interface.
    #[default]
    Fresh,
    /// The name did not resolve: the last address of the same host and port is used.
    Cached { error: String },
    /// Start from Boot: the addresses saved in killswitch.json (root has no DNS at boot).
    Saved,
}

impl Source {
    /// The name `Status.endpoints_source` carries.
    fn as_str(&self) -> &'static str {
        match self {
            Source::Fresh => "fresh",
            Source::Cached { .. } => "cached",
            Source::Saved => "saved",
        }
    }
}

/// The endpoints the kill switch lets through for one server, and where they came from.
struct Resolved {
    list: Vec<(IpAddr, u16)>,
    source: Source,
}

/// Seconds after a start from Boot before the name is resolved again (open question 3).
const SETTLE_AFTER: Duration = Duration::from_secs(10);

/// While the addresses in use are not fresh, the server's name is resolved again this often.
const RETRY_EVERY: Duration = Duration::from_secs(30);

/// The endpoints for `fresh` (the name's usable addresses, or why they could not be had) and the
/// cache of the last usable answer. Pure: the caller records the result. Fresh addresses win.
/// When resolution fails, the cache serves only for the same host and port, and the failure is
/// kept as `Cached { error }`. A fresh answer with no usable address is an error on its own.
fn choose_endpoints(
    fresh: Result<Vec<(IpAddr, u16)>, String>,
    cache: Option<&ServerCache>,
    host: &str,
    port: u16,
) -> Result<Resolved> {
    match fresh {
        Ok(list) if list.is_empty() => bail!("{host}: no usable address"),
        Ok(list) => Ok(Resolved { list, source: Source::Fresh }),
        Err(error) => match cache {
            Some(c) if c.host == host && c.port == port => {
                Ok(Resolved { list: c.endpoints.clone(), source: Source::Cached { error } })
            }
            _ => bail!("{error}"),
        },
    }
}

/// The endpoints the kill switch lets through for `server`. The name is resolved by the helper
/// itself, over the physical interface (`veil_engine::tun::resolve_server`). The system resolver
/// is never used: while a TUN is up it answers with fake addresses. If resolution fails, the last
/// usable answer for the same host and port is used (see `choose_endpoints`).
///
/// In the Boot phase no name can be resolved (root DNS is not allowed), so the addresses saved in
/// killswitch.json are used for the same port. A literal address always resolves to itself.
async fn endpoints_for(shared: &Shared, server: &ServerConfig) -> Result<Resolved> {
    let (host, port) = (server.address.clone(), server.port);
    let in_boot = shared
        .lock()
        .await
        .block
        .as_ref()
        .is_some_and(|b| b.phase == Phase::Boot);
    if in_boot
        && host.parse::<IpAddr>().is_err()
        && let Persisted::Armed(file) = killswitch::read_persist()
        && file.port == port
    {
        tracing::info!("boot block: using the saved addresses of {host}");
        return Ok(Resolved { list: file.endpoints(), source: Source::Saved });
    }
    let fresh = match veil_engine::tun::resolve_server(&host, port).await {
        Ok(ips) => killswitch::usable_endpoints(&ips, port).map_err(|e| format!("{host}: {e}")),
        Err(e) => Err(format!("resolve {host}: {e}")),
    };
    let mut s = shared.lock().await;
    let resolved = choose_endpoints(fresh, s.server_cache.as_ref(), &host, port)?;
    match &resolved.source {
        Source::Fresh => s.server_cache = Some(ServerCache { host, port, endpoints: resolved.list.clone() }),
        Source::Cached { error } => tracing::warn!("{error}; using the last address of {host}"),
        Source::Saved => {}
    }
    Ok(resolved)
}

/// The addresses of `list`, without ports (what the engine dials; the port is the server's).
fn ips_of(list: &[(IpAddr, u16)]) -> Vec<IpAddr> {
    list.iter().map(|(ip, _)| *ip).collect()
}

/// Records the endpoints the engine now dials, for `Status`.
fn remember_endpoints(s: &mut State, resolved: &Resolved) {
    s.endpoints = resolved.list.clone();
    s.endpoints_source = resolved.source.clone();
    s.resolve_error = match &resolved.source {
        Source::Cached { error } => Some(error.clone()),
        _ => None,
    };
}

/// Forgets the endpoints: no engine dials them any more.
fn forget_endpoints(s: &mut State) {
    s.endpoints.clear();
    s.endpoints_source = Source::default();
    s.resolve_error = None;
}

/// The rules for `block` with its servers replaced by `list`. Phase, gateway and GitHub addresses
/// stay as they are (as `Engaged::new` keeps them for the phase).
fn reconnect_block(block: &Engaged, list: Vec<(IpAddr, u16)>, github: &[IpAddr]) -> Engaged {
    Engaged::new(block.phase.clone(), list, block.gateway, github.to_vec())
}

/// The physical gateway if the default route is not the TUN's right now, otherwise the last one seen.
async fn gateway_now(shared: &Shared) -> Option<Ipv4Addr> {
    let found = tokio::task::spawn_blocking(killswitch::current_gateway)
        .await
        .ok()
        .flatten();
    let mut s = shared.lock().await;
    if found.is_some() {
        s.gateway = found;
    }
    s.gateway
}

/// The Held rules for the servers and gateway of `block`, with the GitHub addresses in force.
fn held_from(s: &State, block: &Engaged) -> Engaged {
    Engaged::new(
        Phase::Held,
        block.servers.clone(),
        block.gateway,
        s.github_ips.clone(),
    )
}

/// Puts the kill switch rules in place and records them as the block. Replacement only: pf
/// loads the new anchor in one step, so the previous rules hold until then. Open connections are
/// killed only where the new rules no longer allow them (see `killswitch::state_action`).
/// The caller holds the state lock. On error the recorded block changes only if the anchor
/// already holds the new rules.
async fn engage(s: &mut State, next: Engaged) -> Result<()> {
    let action: StateAction = killswitch::state_action(
        s.block.as_ref().map(Engaged::allowed).as_ref(),
        &next.allowed(),
    );
    let token = s.pf_token.clone();
    let applied =
        tokio::task::spawn_blocking(move || killswitch::apply(token, next, &action)).await?;
    s.pf_token = applied.token;
    if let Some(rules) = applied.rules {
        s.block = Some(rules);
    }
    match applied.error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Removes Veil's rules: flushes the anchor and releases the pf reference. Called only by an
/// explicit Stop, and by a Start without the kill switch (the app sends that only when the
/// setting is off). If the flush fails, the block stays recorded and the watchdog keeps checking it.
async fn lift(s: &mut State, reason: &str) -> Result<()> {
    killswitch::flush_or_noop().await?;
    if s.block.take().is_some() {
        tracing::info!("kill switch lifted: {reason}");
    }
    if let Some(token) = s.pf_token.take() {
        let _ = tokio::task::spawn_blocking(move || killswitch::release(token)).await;
    }
    Ok(())
}

/// Every 5 seconds, while a block is recorded, check pf (see `killswitch::problems`). On any
/// drift, apply the same rules again. States are not flushed by a repair.
pub async fn watchdog(shared: Shared) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        let mut s = shared.lock().await;
        let Some(block) = s.block.clone() else {
            continue;
        };
        let checked = block.clone();
        let problems =
            match tokio::task::spawn_blocking(move || killswitch::problems(&checked)).await {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    tracing::warn!("kill switch: cannot read pf: {e:#}");
                    continue;
                }
                Err(e) => {
                    tracing::error!("kill switch: watchdog check failed: {e:#}");
                    continue;
                }
            };
        if problems.is_empty() {
            continue;
        }
        // A disabled pf dropped our reference with it: enable again with a new one (token None).
        let token = if problems.contains(&"pf disabled") {
            None
        } else {
            s.pf_token.clone()
        };
        let applied = tokio::task::spawn_blocking(move || {
            killswitch::apply(token, block, &StateAction::Keep)
        })
        .await;
        match applied {
            Ok(a) => {
                s.pf_token = a.token;
                if let Some(rules) = a.rules {
                    s.block = Some(rules);
                }
                s.pf_repairs += 1;
                tracing::warn!(
                    "kill switch: pf repaired ({}), repair {}",
                    problems.join("; "),
                    s.pf_repairs
                );
                if let Some(e) = a.error {
                    tracing::error!("kill switch: repair failed, retrying: {e:#}");
                }
            }
            Err(e) => tracing::error!("kill switch: repair task failed: {e:#}"),
        }
    }
}

/// The state and the platform behind it, shared by every connection.
pub struct Daemon {
    state: Mutex<State>,
    host: Box<dyn Host>,
}

pub type Shared = Arc<Daemon>;

impl Daemon {
    /// A helper with nothing running. `binary_hash` is what `Status` reports.
    pub fn new(host: Box<dyn Host>, binary_hash: String) -> Shared {
        Arc::new(Self { state: Mutex::new(State { binary_hash, ..Default::default() }), host })
    }

    async fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().await
    }

    /// Runs one of the host's file operations off the async workers.
    async fn on_host<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&dyn Host) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let daemon = self.clone();
        tokio::task::spawn_blocking(move || f(daemon.host.as_ref())).await.context("helper task failed")?
    }

    /// The service is stopping: ends the engine. The kill switch rules stay as they are.
    pub async fn shut_down(&self) {
        stop(&mut *self.lock().await).await;
    }
}

/// The process a request came from.
#[derive(Debug, Clone, Copy)]
pub struct Client {
    pub pid: u32,
    /// Its user (Unix). Windows checks the user before a request gets here.
    pub uid: u32,
}

/// What the request handler needs from the system it runs on. The functions block.
pub trait Host: Send + Sync {
    /// Checks the client's geo folder and returns the helper's own copy, which the engine may read.
    fn stage_geo(&self, geo_dir: &Path, client: Client) -> Result<PathBuf>;
    /// Where the DNS settings that a TUN replaces are kept.
    fn dns_backup_path(&self) -> Result<PathBuf>;
    /// The folder for GitHub downloads, emptied.
    fn prepare_update_dir(&self) -> Result<PathBuf>;
    /// Moves a finished download into place, readable by the app.
    fn place_download(&self, part: &Path, file: &Path) -> Result<()>;
    /// Watches the client of a session. An error when it is already gone.
    fn watch_client(&self, client: Client) -> Result<Box<dyn ClientWatch>>;
}

/// Tells when the client of a session has exited.
pub trait ClientWatch: Send {
    fn exited(&self) -> bool;
}

async fn stop(state: &mut State) {
    if let Some(w) = state.watcher.take() {
        w.abort();
    }
    if let Some(t) = state.settle.take() {
        t.abort();
    }
    forget_endpoints(state);
    if let Some(engine) = state.engine.take() {
        engine.stop().await;
        release_dns_guard().await;
    }
}

/// Lets names be asked anywhere again (see `killswitch::dns_guard`), after the engine is gone.
async fn release_dns_guard() {
    let released = tokio::task::spawn_blocking(|| killswitch::dns_guard(None)).await;
    if let Ok(Err(e)) = released {
        tracing::warn!("DNS guard: {e:#}");
    }
}

/// After the engine is gone (the client exited, or its TUN died): a Session block becomes Held.
/// The block never goes to Off here; only an explicit Stop lifts it.
async fn hold_after_engine_stop(s: &mut State) {
    forget_endpoints(s);
    let Some(block) = s.block.clone() else { return };
    if !matches!(block.phase, Phase::Session { .. }) {
        return;
    }
    let next = held_from(s, &block);
    match engage(s, next).await {
        Ok(()) => tracing::warn!("TUN stopped: kill switch holds until Start or Stop"),
        Err(e) => tracing::error!("kill switch: cannot move to Held: {e:#}"),
    }
}

/// The addresses of a GitHub host from the helper's own resolver: usable only, IPv4 first.
async fn resolve_github_host(host: &str) -> Result<Vec<IpAddr>> {
    let found = veil_engine::tun::resolve_server(host, 443)
        .await
        .with_context(|| format!("resolve {host}"))?;
    let mut ips: Vec<IpAddr> = found
        .into_iter()
        .filter(|ip| killswitch::is_usable(*ip))
        .collect();
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.dedup();
    if ips.is_empty() {
        bail!("no usable address for {host}");
    }
    Ok(ips)
}

/// Adds GitHub addresses to the Held rules when they are not allowed yet. Session already passes
/// root, and Boot has no DNS, so only Held needs a change.
async fn allow_github_ips(shared: &Shared, ips: &[IpAddr]) -> Result<()> {
    let mut s = shared.lock().await;
    let Some(block) = s.block.clone() else {
        return Ok(());
    };
    if block.phase != Phase::Held || ips.iter().all(|ip| s.github_ips.contains(ip)) {
        return Ok(());
    }
    for ip in ips {
        if !s.github_ips.contains(ip) {
            s.github_ips.push(*ip);
        }
    }
    let next = held_from(&s, &block);
    engage(&mut s, next).await
}

/// Downloads a release asset as root: every host is checked against `github::HOSTS` before the
/// helper connects, and so is every redirect. The file lands in `update/<name>`. The helper does
/// not check the content; the app verifies the signature.
async fn fetch_github(shared: &Shared, url: &str, name: &str) -> Response {
    if !shared.lock().await.github_on {
        return Response::Error {
            message: "GitHub direct updates are off".into(),
        };
    }
    if !github::valid_name(name) {
        return Response::Error {
            message: "the file name is not allowed".into(),
        };
    }
    let mut target = match github::parse_url(url) {
        Ok(t) => t,
        Err(message) => return Response::Error { message },
    };
    let dir = match shared.on_host(|h| h.prepare_update_dir()).await {
        Ok(d) => d,
        Err(e) => {
            return Response::Error {
                message: format!("{e:#}"),
            };
        }
    };
    let part = dir.join(format!(".{name}.part"));
    let file = dir.join(name);
    for _ in 0..=github::MAX_REDIRECTS {
        let ips = match resolve_github_host(&target.host).await {
            Ok(ips) => ips,
            Err(e) => {
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
        };
        if let Err(e) = allow_github_ips(shared, &ips).await {
            return Response::Error {
                message: format!("kill switch: {e:#}"),
            };
        }
        match veil_engine::download::get_to_file(
            &target.host,
            ips[0],
            &target.path,
            &part,
            github::MAX_BYTES,
        )
        .await
        {
            Ok(veil_engine::download::Hop::Redirect(location)) => {
                match github::parse_url(&location) {
                    Ok(next) => target = next,
                    Err(message) => {
                        let _ = std::fs::remove_file(&part);
                        return Response::Error { message };
                    }
                }
            }
            Ok(veil_engine::download::Hop::Body(bytes)) => {
                if let Err(message) = github::check_size(bytes) {
                    let _ = std::fs::remove_file(&part);
                    return Response::Error { message };
                }
                let (from, to) = (part.clone(), file.clone());
                return match shared.on_host(move |h| h.place_download(&from, &to)).await {
                    Ok(()) => Response::Fetched {
                        path: file.to_string_lossy().into_owned(),
                        bytes,
                    },
                    Err(e) => {
                        let _ = std::fs::remove_file(&part);
                        Response::Error {
                            message: format!("cannot place the download: {e:#}"),
                        }
                    }
                };
            }
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Response::Error {
                    message: format!("download from {}: {e}", target.host),
                };
            }
        }
    }
    let _ = std::fs::remove_file(&part);
    Response::Error {
        message: "too many redirects".into(),
    }
}

/// Whether the app named in the cache still counts as there. Only a folder that exists with the
/// bundle missing cancels the boot block; an unreachable folder keeps it (fail closed).
pub fn bundle_present(file: &Persisted) -> bool {
    match file {
        Persisted::Armed(f) => {
            killswitch::bundle_state(Path::new(&f.bundle)) != killswitch::BundleState::Gone
        }
        _ => false,
    }
}

/// Start-up, before the helper serves requests: restores the block that the kernel and the cache
/// call for (see `killswitch::boot_plan`). A cache that cannot be read blocks everything but the
/// local network and DHCP (fail closed).
pub async fn boot_block(shared: &Shared) {
    let (file, kernel, gateway, lifted) = match tokio::task::spawn_blocking(|| {
        let file = killswitch::read_persist();
        if file == Persisted::Absent
            && let Err(e) = killswitch::remove_orphaned_boot_block()
        {
            tracing::error!("kill switch: a boot block without its settings cannot be removed: {e:#}");
        }
        (
            file,
            killswitch::kernel_anchor(),
            killswitch::current_gateway(),
            killswitch::lifted_since_boot(),
        )
    })
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("kill switch: cannot read the saved state ({e}); blocking");
            (Persisted::Corrupt, String::new(), None, false)
        }
    };
    let bundle_exists = bundle_present(&file);
    let plan = match killswitch::boot_plan(&kernel, &file, bundle_exists) {
        // Only the helper started again, not the machine: what the user turned off stays off.
        BootPlan::Boot(_) if lifted => BootPlan::Nothing,
        plan => plan,
    };
    let mut s = shared.lock().await;
    s.persist_armed = matches!(file, Persisted::Armed(_)) && plan != BootPlan::Forget;
    match plan {
        BootPlan::Nothing => {}
        BootPlan::Forget => {
            tracing::warn!(
                "the app named in killswitch.json is gone: block after reboot is removed"
            );
            if let Err(e) = killswitch::remove_persist() {
                tracing::error!("{e:#}");
            }
        }
        BootPlan::Adopt(servers) => {
            let phase = killswitch::adopted_phase(&kernel);
            tracing::info!(
                "kill switch rules from before this helper start ({}): keeping them",
                phase.name()
            );
            if let Err(e) = engage(&mut s, Engaged::new(phase, servers, gateway, Vec::new())).await
            {
                tracing::error!("kill switch: cannot adopt the rules: {e:#}");
            }
        }
        BootPlan::Boot(servers) => {
            tracing::info!(
                "block after reboot: {} saved server address(es)",
                servers.len()
            );
            if let Err(e) = engage(
                &mut s,
                Engaged::new(Phase::Boot, servers, gateway, Vec::new()),
            )
            .await
            {
                tracing::error!("kill switch: cannot apply the boot block: {e:#}");
            }
        }
    }
}

/// Moves the running engine to `resolved`. The kill switch goes first: pf must hold the new
/// addresses before the engine dials them, and the states of addresses that left the rules are
/// killed by the rules change (`killswitch::state_action`). Nothing is stopped or lifted.
async fn repin(shared: &Shared, server: &ServerConfig, resolved: &Resolved) -> Result<()> {
    let mut s = shared.lock().await;
    if s.engine.is_none() {
        bail!("not running");
    }
    if let Some(block) = s.block.clone() {
        let next = reconnect_block(&block, resolved.list.clone(), &s.github_ips);
        engage(&mut s, next).await.context("kill switch")?;
    }
    let Some(engine) = s.engine.as_ref() else { bail!("not running") };
    engine.set_server_endpoints(server.clone(), ips_of(&resolved.list)).await?;
    remember_endpoints(&mut s, resolved);
    Ok(())
}

/// `Request::Reconnect`: resolves the server again and dials the addresses found, while the
/// tunnel stays up. Any failure changes nothing (apart from the cache of the last address).
async fn reconnect(shared: &Shared, server: ServerConfig) -> Response {
    {
        let s = shared.lock().await;
        if s.engine.is_none() {
            return Response::Error { message: "not running".into() };
        }
        if s.block.as_ref().is_some_and(|b| !matches!(b.phase, Phase::Session { .. })) {
            return Response::Error { message: "kill switch: the tunnel is not up".into() };
        }
    }
    let resolved = match endpoints_for(shared, &server).await {
        Ok(r) => r,
        Err(e) => return Response::Error { message: format!("cannot resolve the server: {e:#}") },
    };
    if let Err(e) = repin(shared, &server, &resolved).await {
        return Response::Error { message: format!("{e:#}") };
    }
    if matches!(resolved.source, Source::Fresh)
        && let Err(e) = killswitch::refresh_persist(&resolved.list)
    {
        tracing::warn!("block after reboot: cannot update killswitch.json: {e:#}");
    }
    if let Some(delay) = retry_delay(&resolved.source) {
        let mut s = shared.lock().await;
        watch_resolution(&mut s, shared, server.clone(), delay);
    }
    Response::Reconnected {
        endpoints: resolved.list.iter().map(|(ip, port)| SocketAddr::new(*ip, *port).to_string()).collect(),
        cached: matches!(resolved.source, Source::Cached { .. }),
        resolve_error: match &resolved.source {
            Source::Cached { error } => Some(error.clone()),
            _ => None,
        },
    }
}

/// Whether the re-resolution must dial the fresh addresses. The saved list may be stale, and at the
/// settle time the engine cannot yet tell whether it works (a stall takes 45 s to show), so a
/// different fresh answer is dialled at once, as is any stall. Same list and no stall: nothing.
fn settle_needs_repin(in_use: &[(IpAddr, u16)], fresh: &[(IpAddr, u16)], stalled: bool) -> bool {
    let mut a = in_use.to_vec();
    let mut b = fresh.to_vec();
    a.sort();
    b.sort();
    stalled || a != b
}

/// Re-resolves the server's name while the addresses in use are not fresh (saved from Boot, or taken
/// from the cache because DNS failed), every `RETRY_EVERY`, the first time `first_delay` after the
/// call. Once the answer is fresh, the addresses are replaced if they differ or the tunnel is stalled
/// (see `settle_needs_repin`); otherwise only the source becomes fresh. Ends when the engine stops.
/// Cancelled by `stop` (see `watch_resolution`).
async fn retry_resolve(shared: Shared, server: ServerConfig, first_delay: Duration) {
    let mut wait = first_delay;
    loop {
        tokio::time::sleep(wait).await;
        wait = RETRY_EVERY;
        if shared.lock().await.engine.is_none() {
            return;
        }
        let resolved = match endpoints_for(&shared, &server).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("re-resolving {}: {e:#}; retrying in {}s", server.address, RETRY_EVERY.as_secs());
                continue;
            }
        };
        if !matches!(resolved.source, Source::Fresh) {
            tracing::info!("re-resolving {}: still not fresh; retrying in {}s", server.address, RETRY_EVERY.as_secs());
            continue;
        }
        let (in_use, stalled) = {
            let s = shared.lock().await;
            let Some(engine) = s.engine.as_ref() else { return };
            (s.endpoints.clone(), engine.health().stalled)
        };
        if settle_needs_repin(&in_use, &resolved.list, stalled) {
            tracing::warn!("re-resolved {}: dialling the fresh addresses {:?} instead of {in_use:?}", server.address, resolved.list);
            if let Err(e) = repin(&shared, &server, &resolved).await {
                tracing::warn!("re-pinning {}: {e:#}; retrying in {}s", server.address, RETRY_EVERY.as_secs());
                continue;
            }
            return;
        }
        let mut s = shared.lock().await;
        if s.engine.is_some() {
            s.endpoints_source = Source::Fresh;
            s.resolve_error = None;
        }
        return;
    }
}

/// How long after a start the re-resolution waits first: from Boot at once (the network may not be up
/// yet, so the first try is short), from the cache after a full interval. Fresh needs no retry.
fn retry_delay(source: &Source) -> Option<Duration> {
    match source {
        Source::Fresh => None,
        Source::Saved => Some(SETTLE_AFTER),
        Source::Cached { .. } => Some(RETRY_EVERY),
    }
}

/// Starts the re-resolution, replacing any running one (`State.settle`).
fn watch_resolution(s: &mut State, shared: &Shared, server: ServerConfig, first_delay: Duration) {
    if let Some(t) = s.settle.take() {
        t.abort();
    }
    s.settle = Some(tokio::spawn(retry_resolve(shared.clone(), server, first_delay)));
}

/// Answers one request of a client that the transport has already checked.
pub async fn handle(req: Request, shared: &Shared, client: Client) -> Response {
    match req {
        Request::Status => {
            let mut s = shared.lock().await;
            if s.engine.as_ref().is_some_and(Engine::tun_failed) {
                tracing::error!("TUN packet loop died: stopping helper engine");
                stop(&mut s).await;
                hold_after_engine_stop(&mut s).await;
            }
            let (upload, download) = s.engine.as_ref().map_or((0, 0), |e| {
                (
                    e.stats().upload.load(Ordering::Relaxed),
                    e.stats().download.load(Ordering::Relaxed),
                )
            });
            let health = s.engine.as_ref().map(Engine::health).unwrap_or_default();
            let has_endpoints = !s.endpoints.is_empty();
            Response::Status(Status {
                version: VERSION.into(),
                binary_hash: s.binary_hash.clone(),
                running: s.engine.is_some(),
                upload,
                download,
                standby: s.engine.as_ref().is_some_and(Engine::is_standby),
                block: Some(
                    s.block
                        .as_ref()
                        .map_or("off", |b| b.phase.name())
                        .to_string(),
                ),
                persist_armed: s.persist_armed,
                github_direct: s.github_on,
                stalled: health.stalled,
                server_silent_ms: health.silent_ms,
                unanswered: health.unanswered,
                proxy_failures: health.failures,
                endpoints: s.endpoints.iter().map(|(ip, port)| SocketAddr::new(*ip, *port).to_string()).collect(),
                endpoints_source: has_endpoints.then(|| s.endpoints_source.as_str().to_string()),
                resolve_error: s.resolve_error.clone(),
            })
        }
        Request::Standby { on } => {
            let s = shared.lock().await;
            match s.engine.as_ref() {
                Some(engine) => {
                    engine.set_standby(on);
                    Response::Ok
                }
                None => Response::Error {
                    message: "not running".into(),
                },
            }
        }
        Request::Update {
            server,
            routing,
            geo_dir,
        } => {
            let geo_dir = match shared.on_host(move |h| h.stage_geo(&geo_dir, client)).await {
                Ok(d) => d,
                Err(e) => {
                    return Response::Error {
                        message: format!("{e:#}"),
                    };
                }
            };
            // With the kill switch on, the new server is resolved before anything changes. If that
            // fails, the session keeps its current, working server (fail closed).
            let guarded = shared.lock().await.block.is_some();
            let endpoints = match &server {
                Some(server) if guarded => match endpoints_for(shared, server).await {
                    Ok(ep) => Some(ep),
                    Err(e) => {
                        let message = format!("kill switch: cannot resolve the new server: {e:#}");
                        return Response::Error { message };
                    }
                },
                _ => None,
            };
            let mut s = shared.lock().await;
            let Some(engine) = s.engine.as_ref() else {
                return Response::Error {
                    message: "not running".into(),
                };
            };
            if let Some(routing) = routing
                && let Err(e) = engine.set_routing(&routing, &geo_dir)
            {
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
            let new_server = server.is_some();
            let watched = server.as_deref().cloned();
            if let Some(server) = server {
                // With the block on, the engine dials every resolved address and keeps the host name.
                let result = match &endpoints {
                    Some(ep) => engine.set_server_endpoints(*server, ips_of(&ep.list)).await,
                    None => engine.set_server(*server).await,
                };
                if let Err(e) = result {
                    return Response::Error { message: format!("{e:#}") };
                }
            }
            if new_server && endpoints.is_none() {
                forget_endpoints(&mut s);
            }
            // The new endpoints replace the old ones in one load, after the engine uses them.
            if let Some(ep) = endpoints {
                if let Some(block) = s.block.clone() {
                    let next = reconnect_block(&block, ep.list.clone(), &s.github_ips);
                    if let Err(e) = engage(&mut s, next).await {
                        return Response::Error {
                            message: format!("kill switch: {e:#}"),
                        };
                    }
                }
                remember_endpoints(&mut s, &ep);
                if matches!(ep.source, Source::Fresh)
                    && let Err(e) = killswitch::refresh_persist(&ep.list)
                {
                    tracing::warn!("block after reboot: cannot update killswitch.json: {e:#}");
                }
                if let (Some(delay), Some(sv)) = (retry_delay(&ep.source), watched) {
                    watch_resolution(&mut s, shared, sv, delay);
                }
            }
            Response::Ok
        }
        Request::Reconnect { server } => reconnect(shared, *server).await,
        Request::Release => {
            let mut s = shared.lock().await;
            stop(&mut s).await;
            // Only a Session block changes. Boot and Held have no engine already; Off stays off.
            let Some(block) = s.block.clone() else {
                return Response::Ok;
            };
            if !matches!(block.phase, Phase::Session { .. }) {
                return Response::Ok;
            }
            let next = held_from(&s, &block);
            match engage(&mut s, next).await {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error {
                    message: format!("kill switch: {e:#}"),
                },
            }
        }
        Request::Persist {
            armed,
            server,
            bundle,
        } => {
            if !armed {
                return match killswitch::remove_persist() {
                    Ok(()) => {
                        shared.lock().await.persist_armed = false;
                        Response::Ok
                    }
                    Err(e) => Response::Error {
                        message: format!("{e:#}"),
                    },
                };
            }
            let (Some(server), Some(bundle)) = (server, bundle) else {
                return Response::Error {
                    message: "block after reboot needs the server and the app bundle".into(),
                };
            };
            if !Path::new(&bundle).is_absolute() {
                return Response::Error {
                    message: "the app bundle path must be absolute".into(),
                };
            }
            let resolved = match endpoints_for(shared, &server).await {
                Ok(r) => r,
                Err(e) => {
                    // Fail closed: saved addresses are kept if there are any, and the setting stays armed.
                    if let Persisted::Armed(_) = killswitch::read_persist() {
                        tracing::warn!("block after reboot keeps its saved addresses: {e:#}");
                        shared.lock().await.persist_armed = true;
                        return Response::Ok;
                    }
                    return Response::Error {
                        message: format!("cannot resolve the server: {e:#}"),
                    };
                }
            };
            let Some(file) = PersistFile::from_endpoints(&resolved.list, bundle) else {
                return Response::Error {
                    message: "no usable server address to remember".into(),
                };
            };
            match killswitch::write_persist(&file) {
                Ok(()) => {
                    shared.lock().await.persist_armed = true;
                    Response::Ok
                }
                Err(e) => Response::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        Request::GithubDirect { on } => {
            if !on {
                let mut s = shared.lock().await;
                s.github_on = false;
                s.github_ips.clear();
                if let Some(block) = s.block.clone()
                    && block.phase == Phase::Held
                {
                    let next = held_from(&s, &block);
                    if let Err(e) = engage(&mut s, next).await {
                        return Response::Error {
                            message: format!("kill switch: {e:#}"),
                        };
                    }
                }
                return Response::Ok;
            }
            let mut ips: Vec<IpAddr> = Vec::new();
            for host in github::HOSTS {
                match resolve_github_host(host).await {
                    Ok(found) => ips.extend(found),
                    Err(e) => tracing::warn!("GitHub direct: {e:#}"),
                }
            }
            ips.sort();
            ips.dedup();
            if ips.is_empty() {
                return Response::Error {
                    message: "GitHub direct updates: none of the GitHub hosts could be resolved"
                        .into(),
                };
            }
            let mut s = shared.lock().await;
            s.github_on = true;
            s.github_ips = ips;
            if let Some(block) = s.block.clone()
                && block.phase == Phase::Held
            {
                let next = held_from(&s, &block);
                if let Err(e) = engage(&mut s, next).await {
                    return Response::Error {
                        message: format!("kill switch: {e:#}"),
                    };
                }
            }
            Response::Ok
        }
        Request::FetchGithub { url, name } => fetch_github(shared, &url, &name).await,
        Request::Stop => {
            let mut s = shared.lock().await;
            stop(&mut s).await;
            // An explicit lift, one of the two places rules are removed (with Start without the
            // kill switch). A dead app or helper never gets here. The anchor is flushed even when
            // this process holds no record of rules (for example after launchd restarted it):
            // an empty flush is harmless.
            match lift(&mut s, "stop").await {
                Ok(()) => Response::Ok,
                Err(e) => {
                    tracing::error!("kill switch could not be lifted: {e:#}");
                    Response::Error {
                        message: format!("kill switch could not be lifted: {e:#}"),
                    }
                }
            }
        }
        Request::Start { server, routing, geo_dir, mixed_port, routes, standby, killswitch } => {
            let server: ServerConfig = *server;
            // First: if the client is already gone, nothing starts.
            let watch = match shared.on_host(move |h| h.watch_client(client)).await {
                Ok(w) => w,
                Err(e) => return Response::Error { message: format!("cannot watch the client: {e:#}") },
            };
            // What the engine needs from disk. A failure is reported only after the kill switch rules are
            // in place: an early return here would leave the network open with the switch on.
            let geo_dir = shared.on_host(move |h| h.stage_geo(&geo_dir, client)).await;
            let dns_backup = shared.on_host(|h| h.dns_backup_path()).await;
            let prepared = geo_dir.and_then(|g| Ok((g, dns_backup?)));
            if killswitch && !killswitch::SUPPORTED {
                tracing::warn!("kill switch requested on a platform without a packet filter");
            }
            // The server is resolved before anything changes; the rules already in place (if any)
            // keep blocking everything else while this runs, so the resolution must not depend on them.
            let kill = killswitch && killswitch::SUPPORTED;
            let endpoints = if kill {
                match endpoints_for(shared, &server).await {
                    Ok(ep) => Some(ep),
                    Err(e) => {
                        return Response::Error {
                            message: format!("kill switch: {e:#}"),
                        };
                    }
                }
            } else {
                None
            };
            // Without the kill switch nothing changes on failure: a running session stays.
            if !kill && let Err(e) = &prepared {
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
            let gateway = if kill {
                gateway_now(shared).await
            } else {
                None
            };
            let mut s = shared.lock().await;
            // Replace, never remove first: with the kill switch, the server-only rules (phase Boot)
            // go in as one load before the old engine stops, so only the VPN server is reachable
            // from then on. Without it, rules left by an earlier helper process must not keep the
            // network blocked.
            match &endpoints {
                Some(ep) => {
                    let next = Engaged::new(Phase::Boot, ep.list.clone(), gateway, Vec::new());
                    if let Err(e) = engage(&mut s, next).await {
                        return Response::Error {
                            message: format!("kill switch: {e:#}"),
                        };
                    }
                }
                None => {
                    if let Err(e) = lift(&mut s, "Start without the kill switch").await {
                        return Response::Error {
                            message: format!("clearing old kill switch rules: {e:#}"),
                        };
                    }
                }
            }
            stop(&mut s).await;
            let (geo_dir, dns_backup) = match prepared {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!("TUN not started, kill switch keeps blocking: {e:#}");
                    return Response::Error {
                        message: format!("{e:#}"),
                    };
                }
            };
            let config = EngineConfig {
                listen: SocketAddr::from(([127, 0, 0, 1], mixed_port)),
                server: server.clone(),
                routing,
                geo_dir,
                tun: Some(TunOptions { mtu: 1500, dns_backup, routes }),
                // The engine dials every resolved address and keeps the host name for SNI and Host.
                endpoints: endpoints.as_ref().map(|ep| ips_of(&ep.list)),
            };
            match Engine::start_with_standby(config, standby).await {
                Ok(engine) => {
                    s.engine = Some(engine);
                    if let Some(endpoints) = endpoints {
                        // Second load: the TUN device joins the rules, and root's own traffic passes
                        // (Session). The Boot rules stay in force until this one is loaded.
                        let engine_tun = s
                            .engine
                            .as_ref()
                            .and_then(Engine::tun_name)
                            .unwrap_or_default();
                        let tun = tokio::task::spawn_blocking(move || {
                            killswitch::current_tun(&engine_tun)
                        })
                        .await
                        .ok()
                        .flatten();
                        let Some(tun) = tun else {
                            // Without the TUN device in the rules the session cannot reach the
                            // internet: stop it, keep the block (fail closed).
                            tracing::error!("kill switch: no TUN route after start, stopping TUN");
                            stop(&mut s).await;
                            return Response::Error {
                                message: "kill switch: TUN has no route".into(),
                            };
                        };
                        let next = Engaged::new(
                            Phase::Session { tun },
                            endpoints.list.clone(),
                            gateway,
                            Vec::new(),
                        );
                        if let Err(e) = engage(&mut s, next).await {
                            stop(&mut s).await;
                            return Response::Error {
                                message: format!("kill switch: {e:#}"),
                            };
                        }
                        remember_endpoints(&mut s, &endpoints);
                        if let Some(delay) = retry_delay(&endpoints.source) {
                            watch_resolution(&mut s, shared, server.clone(), delay);
                        }
                        if matches!(endpoints.source, Source::Fresh)
                            && let Err(e) = killswitch::refresh_persist(&endpoints.list)
                        {
                            tracing::warn!(
                                "block after reboot: cannot update killswitch.json: {e:#}"
                            );
                        }
                    } else if routes == TunRoutes::All {
                        // No block: DNS alone is kept inside the tunnel, where the system needs that.
                        let tun = s.engine.as_ref().and_then(Engine::tun_name);
                        let guarded = tokio::task::spawn_blocking(move || killswitch::dns_guard(tun.as_deref())).await;
                        if let Ok(Err(e)) = guarded {
                            tracing::warn!("names may also be asked outside the tunnel: {e:#}");
                        }
                    }
                    let shared = shared.clone();
                    s.watcher = Some(tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            if watch.exited() {
                                tracing::info!("client {} exited, stopping TUN", client.pid);
                                break;
                            }
                            let dead = shared
                                .lock()
                                .await
                                .engine
                                .as_ref()
                                .is_some_and(Engine::tun_failed);
                            if dead {
                                tracing::error!("TUN packet loop died, stopping TUN");
                                break;
                            }
                        }
                        let mut s = shared.lock().await;
                        s.watcher = None; // this task; don't abort ourselves
                        if let Some(engine) = s.engine.take() {
                            engine.stop().await;
                            release_dns_guard().await;
                        }
                        // Session becomes Held: no engine, but the block stays (never Off).
                        hold_after_engine_stop(&mut s).await;
                    }));
                    Response::Ok
                }
                Err(e) => {
                    // The rules stay: a failed start must not open the network.
                    if s.block.is_some() {
                        tracing::warn!("TUN failed to start: kill switch keeps blocking");
                    }
                    Response::Error {
                        message: format!("{e:#}"),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cache(host: &str, port: u16, ips: &[&str]) -> ServerCache {
        ServerCache { host: host.into(), port, endpoints: ips.iter().map(|s| (ip(s), port)).collect() }
    }

    #[test]
    fn choose_fresh_wins_over_the_cache() {
        let c = cache("vpn.example", 443, &["203.0.113.7"]);
        let fresh = vec![(ip("203.0.113.8"), 443)];
        let got = choose_endpoints(Ok(fresh.clone()), Some(&c), "vpn.example", 443).unwrap();
        assert_eq!(got.list, fresh);
        assert_eq!(got.source, Source::Fresh);
        // Without a cache a fresh answer is the same.
        let got = choose_endpoints(Ok(fresh.clone()), None, "vpn.example", 443).unwrap();
        assert_eq!((got.list, got.source), (fresh, Source::Fresh));
    }

    #[test]
    fn choose_failure_with_cache_for_same_host_and_port_is_cached() {
        let c = cache("vpn.example", 443, &["203.0.113.7", "2001:db8::7"]);
        let got = choose_endpoints(Err("resolve vpn.example: timeout".into()), Some(&c), "vpn.example", 443).unwrap();
        assert_eq!(got.list, c.endpoints);
        assert_eq!(got.source, Source::Cached { error: "resolve vpn.example: timeout".into() });
        assert_eq!(got.source.as_str(), "cached");
    }

    #[test]
    fn choose_failure_with_cache_for_other_host_or_port_is_an_error() {
        let other_host = cache("other.example", 443, &["203.0.113.7"]);
        assert!(choose_endpoints(Err("resolve vpn.example: x".into()), Some(&other_host), "vpn.example", 443).is_err());
        let other_port = cache("vpn.example", 8443, &["203.0.113.7"]);
        assert!(choose_endpoints(Err("resolve vpn.example: x".into()), Some(&other_port), "vpn.example", 443).is_err());
        assert!(choose_endpoints(Err("resolve vpn.example: x".into()), None, "vpn.example", 443).is_err());
    }

    #[test]
    fn choose_fresh_without_usable_address_is_an_error() {
        let c = cache("vpn.example", 443, &["203.0.113.7"]);
        assert!(choose_endpoints(Ok(Vec::new()), Some(&c), "vpn.example", 443).is_err());
        assert!(choose_endpoints(Ok(Vec::new()), None, "vpn.example", 443).is_err());
    }

    #[test]
    fn retry_waits_only_while_the_addresses_are_not_fresh() {
        assert_eq!(retry_delay(&Source::Fresh), None);
        assert_eq!(retry_delay(&Source::Saved), Some(SETTLE_AFTER));
        assert_eq!(retry_delay(&Source::Cached { error: String::new() }), Some(RETRY_EVERY));
    }

    #[test]
    fn settle_repins_only_when_the_answer_changed_or_stalled() {
        let a = (ip("203.0.113.7"), 443);
        let b = (ip("203.0.113.8"), 443);
        // Same addresses in another order: nothing to do.
        assert!(!settle_needs_repin(&[a, b], &[b, a], false));
        // A different fresh answer is dialled at once, even before any stall shows.
        assert!(settle_needs_repin(&[a], &[b], false));
        // A stall repins even when the answer is the same.
        assert!(settle_needs_repin(&[a], &[a], true));
    }

    #[test]
    fn source_names_match_the_status_field() {
        assert_eq!(Source::Fresh.as_str(), "fresh");
        assert_eq!(Source::Saved.as_str(), "saved");
        assert_eq!(Source::Cached { error: String::new() }.as_str(), "cached");
    }

    fn held_block(github: Vec<IpAddr>) -> Engaged {
        Engaged::new(Phase::Held, vec![(ip("203.0.113.7"), 443)], Some("192.168.1.1".parse().unwrap()), github)
    }

    fn session_block() -> Engaged {
        Engaged::new(
            Phase::Session { tun: "utun4".into() },
            vec![(ip("203.0.113.7"), 443)],
            Some("192.168.1.1".parse().unwrap()),
            Vec::new(),
        )
    }

    #[test]
    fn reconnect_block_keeps_phase_gateway_and_github() {
        let gh = vec![ip("140.82.112.3")];
        let block = held_block(gh.clone());
        let next = reconnect_block(&block, vec![(ip("203.0.113.8"), 443)], &gh);
        assert_eq!(next.phase, block.phase);
        assert_eq!(next.gateway, block.gateway);
        assert_eq!(next.github, gh);
        assert_eq!(next.servers, vec![(ip("203.0.113.8"), 443)]);

        let block = session_block();
        let next = reconnect_block(&block, vec![(ip("203.0.113.8"), 443)], &[]);
        assert_eq!(next.phase, Phase::Session { tun: "utun4".into() });
        assert_eq!(next.gateway, block.gateway);
        assert!(next.github.is_empty());
        assert!(next.loaded.is_empty(), "the rules are not loaded yet");
    }

    #[test]
    fn reconnect_rules_name_the_new_address_only() {
        let block = session_block();
        let next = reconnect_block(&block, vec![(ip("203.0.113.8"), 443)], &[]);
        let r = killswitch::render_rules(&next);
        assert!(r.contains("203.0.113.8"), "the new address is allowed");
        assert!(!r.contains("203.0.113.7"), "the old address is no longer allowed");
        #[cfg(target_os = "macos")]
        {
            assert!(r.contains("pass out quick inet proto { tcp udp } to 203.0.113.8 port 443 keep state"));
            assert!(r.trim_end().ends_with("block drop quick all"));
        }
        // Only the servers changed: everything else the block allows is the same.
        let rest = |e: &Engaged| -> std::collections::BTreeSet<killswitch::Allow> {
            e.allowed().into_iter().filter(|a| !matches!(a, killswitch::Allow::Endpoint(..))).collect()
        };
        assert_eq!(rest(&next), rest(&block));
    }

    #[test]
    fn reconnect_removes_only_the_old_address_states() {
        let block = session_block();
        let next = reconnect_block(&block, vec![(ip("203.0.113.8"), 443)], &[]);
        let action = killswitch::state_action(Some(&block.allowed()), &next.allowed());
        assert_eq!(action, killswitch::StateAction::KillHosts(vec![ip("203.0.113.7")]));
    }
}
