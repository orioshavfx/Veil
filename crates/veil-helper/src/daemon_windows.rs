//! The Windows helper service: the SCM entry point, the named-pipe server, and the request handler.
//!
//! It answers the same requests as the Unix daemon (`daemon_unix.rs`) with the same JSON lines. Stage 1 has
//! no packet filter here, so kill-switch requests (Start with the kill switch, Release, Persist armed) get
//! an explicit "not available" error, and the engine is stopped by Stop, by a dead TUN, by the client's
//! exit, and by the service stop.

use std::ffi::c_void;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use veil_config::ServerConfig;
use tokio::sync::{Mutex, Notify};
use veil_engine::tun::TunOptions;
use veil_engine::{Engine, EngineConfig};

use crate::github;
use crate::windows::state_dir;
use crate::windows_native::{self as native, ProcessWatch, SecurityAttributes};
use crate::windows_plan as plan;
use crate::{BAD_REQUEST, Request, Response, Status, VERSION};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

/// The answer to every kill-switch request on Windows in stage 1.
pub const NOT_AVAILABLE: &str = "the kill switch is not available on Windows yet";

const GEO_FILES: [&str; 2] = ["geoip.dat", "geosite.dat"];
const GEO_MAX_SIZE: u64 = 64 << 20;
/// Win32: a service that exits with a code of its own reports this error code.
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const NO_ERROR: u32 = 0;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// The engine and the bookkeeping the handler needs. There is no kill-switch state in stage 1.
#[derive(Default)]
struct State {
    binary_hash: String,
    engine: Option<Engine>,
    watcher: Option<tokio::task::JoinHandle<()>>,
    /// GitHub direct downloads are on (see `Request::GithubDirect`).
    github_on: bool,
}

type Shared = Arc<Mutex<State>>;

/// The installing user's SID from the service command line (`--sid`).
static SID: OnceLock<String> = OnceLock::new();
/// Wakes the accept loop when the service is asked to stop.
static STOP: OnceLock<Arc<Notify>> = OnceLock::new();
/// The SERVICE_STATUS_HANDLE, kept as an integer so it can be read from the control handler.
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Hands control to the Service Control Manager. Returns when the service has stopped.
pub fn run_service(sid: String) -> Result<()> {
    if !plan::valid_sid(&sid) {
        bail!("not a SID: {sid}");
    }
    let _ = SID.set(sid);
    let name = native::wide(plan::SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(native::last_error(
            "StartServiceCtrlDispatcherW (run the helper with --service only from the service manager)",
        ));
    }
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let stop = Arc::new(Notify::new());
    let _ = STOP.set(stop.clone());
    let name = native::wide(plan::SERVICE_NAME);
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    report(SERVICE_START_PENDING, 0, 0, 10_000);
    let result = run(stop);
    match &result {
        Ok(()) => report(SERVICE_STOPPED, 0, 0, 0),
        Err(e) => {
            tracing::error!("the helper service failed: {e:#}");
            report(SERVICE_STOPPED, 0, 1, 0);
        }
    }
}

/// Service control requests. Stop and shutdown stop the engine (through the accept loop) and never flush anything.
unsafe extern "system" fn control(
    ctrl: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match ctrl {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, 0, 0, 10_000);
            if let Some(stop) = STOP.get() {
                stop.notify_one();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(state: u32, accepted: u32, exit_code: u32, wait_ms: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
    if handle.is_null() {
        return;
    }
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        accepted
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: if exit_code == 0 {
            NO_ERROR
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: exit_code,
        dwCheckPoint: 0,
        dwWaitHint: wait_ms,
    };
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

fn run(stop: Arc<Notify>) -> Result<()> {
    // The log lives in the protected state folder, so the folder is made before the log is opened.
    let _ = ensure_state_tree();
    init_tracing();
    let sid = SID
        .get()
        .cloned()
        .context("the service was started without --sid")?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the runtime")?;
    runtime.block_on(serve(sid, stop))
}

fn init_tracing() {
    let log = state_dir().join("helper.log");
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false);
    let opened = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log);
    let _ = match opened {
        Ok(file) => builder.with_writer(std::sync::Mutex::new(file)).try_init(),
        Err(_) => builder.try_init(),
    };
}

/// The pipe and the engine's lifetime: restores leftover DNS, creates the first pipe instance (the name
/// is taken by this process only), reports RUNNING, serves until stopped, then stops the engine.
async fn serve(sid: String, stop: Arc<Notify>) -> Result<()> {
    let dns_backup = dns_backup_path()?;
    match veil_sysproxy::dns_restore(&dns_backup) {
        Ok(true) => tracing::info!("restored DNS settings left by a previous run"),
        Ok(false) => {}
        Err(e) => tracing::warn!("cannot restore leftover DNS settings: {e:#}"),
    }
    let sddl = plan::pipe_sddl(&sid).map_err(anyhow::Error::msg)?;
    let security = native::security_from_sddl(&sddl)?;
    let first = create_instance(true, &security)?;
    let binary_hash = std::env::current_exe()
        .ok()
        .and_then(|p| crate::file_hash(&p).ok())
        .unwrap_or_default();
    let shared: Shared = Arc::new(Mutex::new(State {
        binary_hash,
        ..Default::default()
    }));
    report(SERVICE_RUNNING, 0, 0, 0);
    tracing::info!(
        "veil-helper {VERSION} listening on {} for {sid}",
        plan::PIPE_NAME
    );
    let served = accept_loop(sid, security, first, shared.clone(), stop).await;
    stop_engine(&mut *shared.lock().await).await;
    served
}

async fn accept_loop(
    sid: String,
    security: SecurityAttributes,
    mut server: NamedPipeServer,
    shared: Shared,
    stop: Arc<Notify>,
) -> Result<()> {
    loop {
        tokio::select! {
            connected = server.connect() => connected.context("pipe connect failed")?,
            _ = stop.notified() => {
                tracing::info!("stopping");
                return Ok(());
            }
        }
        // The next instance exists before this client is served, so the name is never free for long.
        let next = create_instance(false, &security)?;
        let conn = std::mem::replace(&mut server, next);
        let (shared, sid) = (shared.clone(), sid.clone());
        tokio::spawn(async move {
            if let Err(e) = serve_conn(conn, &sid, shared).await {
                tracing::warn!("{e:#}");
            }
        });
    }
}

fn create_instance(first: bool, security: &SecurityAttributes) -> Result<NamedPipeServer> {
    let raw = &security.attrs as *const _ as *mut c_void;
    // SAFETY: `raw` points at SECURITY_ATTRIBUTES that `security` owns and keeps alive for the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(plan::PIPE_NAME, raw)
    }
    .with_context(|| {
        format!(
            "cannot create the helper pipe ({})",
            if first {
                "first instance"
            } else {
                "next instance"
            }
        )
    })
}

/// One connection: the peer check, one request line, one response line.
async fn serve_conn(conn: NamedPipeServer, sid: &str, shared: Shared) -> Result<()> {
    let raw = conn.as_raw_handle() as usize;
    let owner = sid.to_string();
    // The peer check impersonates the client, so it runs on one blocking thread with nothing in between.
    let pid = tokio::task::spawn_blocking(move || -> Result<u32> {
        let handle = raw as HANDLE;
        let owner = native::sid_from_string(&owner)?;
        native::check_pipe_peer(handle, &owner)?;
        let pid = native::pipe_client_pid(handle)?;
        if pid == 0 {
            bail!("cannot determine the client process");
        }
        Ok(pid)
    })
    .await
    .context("peer check task failed")??;

    let (r, mut w) = tokio::io::split(conn);
    let mut line = String::new();
    // A silent or endless client must not hold the connection.
    match tokio::time::timeout(
        Duration::from_secs(10),
        BufReader::new(r.take(1 << 20)).read_line(&mut line),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => bail!("timed out reading request"),
    }
    let resp = match serde_json::from_str::<Request>(&line) {
        Ok(req) => handle(req, &shared, sid, pid).await,
        Err(e) => Response::Error {
            message: format!("{BAD_REQUEST} {e}"),
        },
    };
    let mut out = serde_json::to_vec(&resp)?;
    out.push(b'\n');
    w.write_all(&out).await?;
    Ok(())
}

fn error(message: impl Into<String>) -> Response {
    Response::Error {
        message: message.into(),
    }
}

async fn handle(req: Request, shared: &Shared, sid: &str, client_pid: u32) -> Response {
    match req {
        Request::Status => {
            let mut s = shared.lock().await;
            if s.engine.as_ref().is_some_and(Engine::tun_failed) {
                tracing::error!("TUN packet loop died: stopping helper engine");
                stop_engine(&mut s).await;
            }
            let (upload, download) = s.engine.as_ref().map_or((0, 0), |e| {
                use std::sync::atomic::Ordering::Relaxed;
                (
                    e.stats().upload.load(Relaxed),
                    e.stats().download.load(Relaxed),
                )
            });
            // Liveness of the server, as on the Unix helper (the engine keeps the counters).
            let health = s.engine.as_ref().map(Engine::health);
            Response::Status(Status {
                version: VERSION.into(),
                binary_hash: s.binary_hash.clone(),
                running: s.engine.is_some(),
                upload,
                download,
                standby: s.engine.as_ref().is_some_and(Engine::is_standby),
                block: Some("off".into()),
                persist_armed: false,
                github_direct: s.github_on,
                stalled: health.as_ref().is_some_and(|h| h.stalled),
                server_silent_ms: health.as_ref().and_then(|h| h.silent_ms),
                unanswered: health.as_ref().map_or(0, |h| h.unanswered),
                proxy_failures: health.as_ref().map_or(0, |h| h.failures),
                endpoints: Vec::new(),
                endpoints_source: None,
                resolve_error: None,
            })
        }
        Request::Reconnect { server } => reconnect(shared, *server).await,
        Request::Standby { on } => {
            let s = shared.lock().await;
            match s.engine.as_ref() {
                Some(engine) => {
                    engine.set_standby(on);
                    Response::Ok
                }
                None => error("not running"),
            }
        }
        Request::Update {
            server,
            routing,
            geo_dir,
        } => {
            let geo_dir = match stage_geo(geo_dir, sid.to_string()).await {
                Ok(d) => d,
                Err(e) => return error(format!("{e:#}")),
            };
            let s = shared.lock().await;
            let Some(engine) = s.engine.as_ref() else {
                return error("not running");
            };
            if let Some(routing) = routing
                && let Err(e) = engine.set_routing(&routing, &geo_dir)
            {
                return error(format!("{e:#}"));
            }
            if let Some(server) = server
                && let Err(e) = engine.set_server(*server).await
            {
                return error(format!("{e:#}"));
            }
            Response::Ok
        }
        // Stage 1 has no block to hold: Release is a kill-switch request.
        Request::Release => error(NOT_AVAILABLE),
        Request::Persist { armed, .. } => {
            if armed {
                error(NOT_AVAILABLE)
            } else {
                // Nothing is armed on Windows, so disarming has nothing to do.
                Response::Ok
            }
        }
        Request::GithubDirect { on } => {
            if !on {
                shared.lock().await.github_on = false;
                return Response::Ok;
            }
            let mut any = false;
            for host in github::HOSTS {
                match resolve_github_host(host).await {
                    Ok(_) => any = true,
                    Err(e) => tracing::warn!("GitHub direct: {e:#}"),
                }
            }
            if !any {
                return error("GitHub direct updates: none of the GitHub hosts could be resolved");
            }
            shared.lock().await.github_on = true;
            Response::Ok
        }
        Request::FetchGithub { url, name } => fetch_github(shared, &url, &name).await,
        Request::Stop => {
            let mut s = shared.lock().await;
            stop_engine(&mut s).await;
            Response::Ok
        }
        Request::Start {
            server,
            routing,
            geo_dir,
            mixed_port,
            routes,
            standby,
            killswitch,
            tailscale: _,
        } => {
            if killswitch {
                return error(NOT_AVAILABLE);
            }
            // Opened first: if the client is already gone, nothing starts.
            let watch = match ProcessWatch::open(client_pid) {
                Ok(w) => w,
                Err(e) => return error(format!("cannot watch the client: {e:#}")),
            };
            let geo_dir = match stage_geo(geo_dir, sid.to_string()).await {
                Ok(d) => d,
                Err(e) => return error(format!("{e:#}")),
            };
            let dns_backup = match dns_backup_path() {
                Ok(p) => p,
                Err(e) => return error(format!("{e:#}")),
            };
            let mut s = shared.lock().await;
            stop_engine(&mut s).await;
            let config = EngineConfig {
                listen: SocketAddr::from(([127, 0, 0, 1], mixed_port)),
                server: *server,
                routing,
                geo_dir,
                tun: Some(TunOptions {
                    mtu: 1500,
                    dns_backup,
                    routes,
                }),
                endpoints: None,
            };
            match Engine::start_with_standby(config, standby).await {
                Ok(engine) => {
                    s.engine = Some(engine);
                    let shared = shared.clone();
                    s.watcher = Some(tokio::spawn(watch_client(watch, shared)));
                    Response::Ok
                }
                Err(e) => error(format!("{e:#}")),
            }
        }
    }
}

/// Stops the engine when its client exits or its TUN dies. Nothing is held afterwards (no block in stage 1).
/// `Request::Reconnect` on Windows: resolves the server again and dials the addresses found. The
/// tunnel stays up. Windows has no kill switch yet, so a failed lookup only keeps the current
/// addresses and reports the error.
async fn reconnect(shared: &Shared, server: ServerConfig) -> Response {
    {
        let s = shared.lock().await;
        if s.engine.is_none() {
            return error("not running");
        }
    }
    let port = server.port;
    let host = server.address.clone();
    let ips: Vec<IpAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addrs) => {
            let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            ips.sort();
            ips.dedup();
            ips
        }
        Err(e) => return error(format!("cannot resolve the server: {e}")),
    };
    if ips.is_empty() {
        return error(format!("cannot resolve the server: {host} has no address"));
    }
    let s = shared.lock().await;
    let Some(engine) = s.engine.as_ref() else {
        return error("not running");
    };
    if let Err(e) = engine.set_server_endpoints(server, ips.clone()).await {
        return error(format!("{e:#}"));
    }
    Response::Reconnected {
        endpoints: ips.iter().map(|ip| SocketAddr::new(*ip, port).to_string()).collect(),
        cached: false,
        resolve_error: None,
    }
}

async fn watch_client(watch: ProcessWatch, shared: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if watch.exited() {
            tracing::info!("the client exited, stopping TUN");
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
    s.watcher = None; // this task; do not abort ourselves
    if let Some(engine) = s.engine.take() {
        engine.stop().await;
    }
}

async fn stop_engine(state: &mut State) {
    if let Some(w) = state.watcher.take() {
        w.abort();
    }
    if let Some(engine) = state.engine.take() {
        engine.stop().await;
    }
}

fn ensure_state_tree() -> Result<PathBuf> {
    let state = state_dir();
    if let Some(parent) = state.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    native::ensure_protected_dir(&state, plan::STATE_DIR_SDDL)?;
    Ok(state)
}

fn dns_backup_path() -> Result<PathBuf> {
    Ok(ensure_state_tree()?.join("dns-backup.json"))
}

/// `canonicalize` with the `\\?\` prefix removed.
fn canonical(p: &Path) -> std::io::Result<PathBuf> {
    let c = p.canonicalize()?;
    Ok(PathBuf::from(plan::strip_verbatim(&c.to_string_lossy())))
}

/// The client chooses where root reads geoip/geosite from, so accept only a folder inside the installing user's
/// profile, reached without links, and owned by that user.
fn check_geo_dir(dir: &Path, sid: &str) -> Result<PathBuf> {
    let canon = canonical(dir).with_context(|| format!("invalid geo dir {}", dir.display()))?;
    let profile = canonical(&native::profile_dir(sid)?)
        .context("cannot resolve the profile folder of the installing user")?;
    let inside = |p: &Path| plan::path_is_within(&p.to_string_lossy(), &profile.to_string_lossy());
    if !inside(&canon) {
        bail!(
            "geo dir {} is outside the client's profile folder",
            canon.display()
        );
    }
    for ancestor in canon.ancestors() {
        if !inside(ancestor) {
            break;
        }
        native::reject_reparse(ancestor)?;
    }
    let owner = native::sid_from_string(sid)?;
    if !native::path_owner_is(&canon, &owner)? {
        bail!("geo dir {} is not owned by the client", canon.display());
    }
    Ok(canon)
}

/// The root-only folder the engine reads geo files from.
fn geo_stage_dir() -> Result<PathBuf> {
    let dir = ensure_state_tree()?.join(plan::GEO_SUBDIR);
    native::ensure_protected_dir(&dir, plan::STATE_DIR_SDDL)?;
    Ok(dir)
}

/// Copies one geo file into `dst` without trusting any path: the source is opened without following links,
/// checked on that handle (a regular file, owned by the client, within the size limit) and copied through a
/// temporary file that replaces the old copy in one move. A missing source removes a stale copy.
fn copy_geo_file(src_dir: &Path, dst_dir: &Path, name: &str, owner: &native::Sid) -> Result<()> {
    use std::io::Read;
    use std::os::windows::fs::MetadataExt;
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let src = src_dir.join(name);
    let dst = dst_dir.join(name);
    let link_meta = match std::fs::symlink_metadata(&src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::remove_file(&dst) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("cannot remove stale {}", dst.display()));
                }
            }
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", src.display())),
    };
    if link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("{} is a link, which is not allowed", src.display());
    }
    let input =
        native::open_no_follow(&src).with_context(|| format!("cannot open {}", src.display()))?;
    let meta = input.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("{} is not a regular file", src.display());
    }
    if !native::file_owner_is(&input, owner)? {
        bail!("{} is not owned by the client", src.display());
    }
    if meta.len() > GEO_MAX_SIZE {
        bail!(
            "{} is too large ({} bytes, limit {GEO_MAX_SIZE})",
            src.display(),
            meta.len()
        );
    }
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = dst_dir.join(format!(".{name}.{}.{n}.tmp", std::process::id()));
    let written = (|| -> Result<()> {
        let mut out =
            File::create_new(&tmp).with_context(|| format!("cannot create {}", tmp.display()))?;
        // The file may grow after the check: bound the read as well.
        let copied = std::io::copy(&mut (&input).take(GEO_MAX_SIZE + 1), &mut out)?;
        if copied > GEO_MAX_SIZE {
            bail!("{} grew beyond the size limit", src.display());
        }
        out.sync_all()?;
        Ok(())
    })()
    .and_then(|()| native::move_replace(&tmp, &dst));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Validates the client's geo folder and returns the root-owned copy the engine may read.
async fn stage_geo(geo_dir: PathBuf, sid: String) -> Result<PathBuf> {
    tokio::task::spawn_blocking(move || {
        let src = check_geo_dir(&geo_dir, &sid)?;
        let dst = geo_stage_dir()?;
        let owner = native::sid_from_string(&sid)?;
        for name in GEO_FILES {
            copy_geo_file(&src, &dst, name, &owner)?;
        }
        Ok(dst)
    })
    .await
    .context("geo copy task failed")?
}

/// The addresses of a GitHub host from the helper's own resolver, IPv4 first.
async fn resolve_github_host(host: &str) -> Result<Vec<IpAddr>> {
    let found = veil_engine::tun::resolve_server(host, 443)
        .await
        .with_context(|| format!("resolve {host}"))?;
    let mut ips: Vec<IpAddr> = found.into_iter().filter(|ip| is_public(*ip)).collect();
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.dedup();
    if ips.is_empty() {
        bail!("no usable address for {host}");
    }
    Ok(ips)
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4 == Ipv4Addr::BROADCAST)
        }
        IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_loopback()),
    }
}

/// Where GitHub downloads land, emptied before each download.
async fn prepare_update_dir() -> Result<PathBuf> {
    tokio::task::spawn_blocking(|| -> Result<PathBuf> {
        let dir = ensure_state_tree()?.join(plan::UPDATE_SUBDIR);
        native::ensure_protected_dir(&dir, plan::UPDATE_DIR_SDDL)?;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(dir)
    })
    .await?
}

/// Downloads a release asset from one of the three GitHub hosts (https only), into `update\<name>`. Every host
/// is checked before connecting, including each redirect. The helper does not check the content; the app does.
async fn fetch_github(shared: &Shared, url: &str, name: &str) -> Response {
    if !shared.lock().await.github_on {
        return error("GitHub direct updates are off");
    }
    if !github::valid_name(name) {
        return error("the file name is not allowed");
    }
    let mut target = match github::parse_url(url) {
        Ok(t) => t,
        Err(message) => return error(message),
    };
    let dir = match prepare_update_dir().await {
        Ok(d) => d,
        Err(e) => return error(format!("{e:#}")),
    };
    let part = dir.join(format!(".{name}.part"));
    let file = dir.join(name);
    for _ in 0..=github::MAX_REDIRECTS {
        let ips = match resolve_github_host(&target.host).await {
            Ok(ips) => ips,
            Err(e) => return error(format!("{e:#}")),
        };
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
                        return error(message);
                    }
                }
            }
            Ok(veil_engine::download::Hop::Body(bytes)) => {
                if let Err(message) = github::check_size(bytes) {
                    let _ = std::fs::remove_file(&part);
                    return error(message);
                }
                return match native::move_replace(&part, &file) {
                    Ok(()) => Response::Fetched {
                        path: file.to_string_lossy().into_owned(),
                        bytes,
                    },
                    Err(e) => {
                        let _ = std::fs::remove_file(&part);
                        error(format!("cannot place the download: {e:#}"))
                    }
                };
            }
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return error(format!("download from {}: {e}", target.host));
            }
        }
    }
    let _ = std::fs::remove_file(&part);
    error("too many redirects")
}
