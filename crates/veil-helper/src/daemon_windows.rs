//! The Windows helper service: the SCM entry point, the named-pipe server, the check of the client, and the
//! files. Requests are answered in `daemon.rs`, the same way as on macOS and Linux.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::Notify;

use crate::daemon::{self, Client, ClientWatch, Daemon, Host, Shared};
use crate::windows::state_dir;
use crate::windows_native::{self as native, ProcessWatch, SecurityAttributes};
use crate::windows_plan as plan;
use crate::{BAD_REQUEST, Request, Response, VERSION};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

const GEO_FILES: [&str; 2] = ["geoip.dat", "geosite.dat"];
const GEO_MAX_SIZE: u64 = 64 << 20;
/// Win32: a service that exits with a code of its own reports this error code.
const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
const NO_ERROR: u32 = 0;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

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
    let shared = Daemon::new(Box::new(WindowsHost { sid: sid.clone() }), binary_hash);
    match crate::killswitch::wfp::renew_provider() {
        Ok(true) => tracing::info!("kill switch: the filters of an older version now name the service"),
        Ok(false) => {}
        Err(e) => tracing::error!("kill switch: cannot renew the filters of an older version: {e:#}"),
    }
    // The block that was in force, or the one from before the restart, before the first request.
    daemon::boot_block(&shared).await;
    tokio::spawn(daemon::watchdog(shared.clone()));
    report(SERVICE_RUNNING, 0, 0, 0);
    tracing::info!(
        "veil-helper {VERSION} listening on {} for {sid}",
        plan::PIPE_NAME
    );
    let served = accept_loop(sid, security, first, shared.clone(), stop).await;
    shared.shut_down().await;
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
        Ok(req) => daemon::handle(req, &shared, Client { pid, uid: 0 }).await,
        Err(e) => Response::Error {
            message: format!("{BAD_REQUEST} {e}"),
        },
    };
    let mut out = serde_json::to_vec(&resp)?;
    out.push(b'\n');
    w.write_all(&out).await?;
    Ok(())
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

/// Who may own the geo folder and files: the installing user, or the Administrators group, which Windows makes
/// the owner of what an elevated process creates. Only an administrator can set that owner.
fn geo_owners(sid: &str) -> Result<[native::Sid; 2]> {
    Ok([
        native::sid_from_string(sid)?,
        native::sid_from_string("S-1-5-32-544")?,
    ])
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
    let mut owned = false;
    for owner in geo_owners(sid)? {
        owned |= native::path_owner_is(&canon, &owner)?;
    }
    if !owned {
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
fn copy_geo_file(src_dir: &Path, dst_dir: &Path, name: &str, owners: &[native::Sid]) -> Result<()> {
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
    let mut owned = false;
    for owner in owners {
        owned |= native::file_owner_is(&input, owner)?;
    }
    if !owned {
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

/// The Windows side of the shared request handler.
struct WindowsHost {
    /// The installing user, the only client besides SYSTEM.
    sid: String,
}

impl Host for WindowsHost {
    fn stage_geo(&self, geo_dir: &Path, _client: Client) -> Result<PathBuf> {
        let src = check_geo_dir(geo_dir, &self.sid)?;
        let dst = geo_stage_dir()?;
        let owners = geo_owners(&self.sid)?;
        for name in GEO_FILES {
            copy_geo_file(&src, &dst, name, &owners)?;
        }
        Ok(dst)
    }

    fn dns_backup_path(&self) -> Result<PathBuf> {
        dns_backup_path()
    }

    fn prepare_update_dir(&self) -> Result<PathBuf> {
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
    }

    /// The folder's access list, which the file inherits, lets the app read it.
    fn place_download(&self, part: &Path, file: &Path) -> Result<()> {
        native::move_replace(part, file)
    }

    fn watch_client(&self, client: Client) -> Result<Box<dyn ClientWatch>> {
        Ok(Box::new(ProcessWatch::open(client.pid)?))
    }
}

impl ClientWatch for ProcessWatch {
    fn exited(&self) -> bool {
        ProcessWatch::exited(self)
    }
}
