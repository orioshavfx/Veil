//! In-app updates from GitHub Releases, for copies that can replace themselves: the macOS app bundle, a Veil
//! installed with the Windows installer, and the Linux .deb and AppImage.
//!
//! The Rust API of `tauri-plugin-updater` is used directly: the window gets no `updater:*` permissions, only
//! the commands below. `latest.json` of the latest GitHub release names the version and, for each system,
//! the package and its minisign signature; the download is checked against [`UPDATER_PUBKEY`] (and the
//! version it was signed for) before the VPN is stopped and anything is installed. Other copies (the
//! Windows zip, a build from source) only point to the releases page.

use std::sync::atomic::{AtomicU8, Ordering};

use serde::Serialize;
use tauri::utils::config::BundleType;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;

use crate::core::Core;

/// Public key of the update signing key pair (the contents of `update.key.pub`, as printed by
/// `app/tools/gen-update-key.sh`). Empty: this build has no key, updates are off and nothing
/// is downloaded; the UI says "Updates are not configured in this build".
pub const UPDATER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEFGMTYzMzk1QTZFNjg5OEIKUldTTGllYW1sVE1XcjdheldIWityU003MEt4dzhwSWpnRjhGLzhZZndGYWpJbUJLbUQ1UXE5N28K";

/// Only HTTPS, only github.com: `releases/latest` is the newest release that is neither a
/// draft nor a prerelease.
pub const UPDATE_ENDPOINT: &str = "https://github.com/orioshavfx/Veil/releases/latest/download/latest.json";
pub const RELEASES_PAGE: &str = "https://github.com/orioshavfx/Veil/releases";

const NOT_CONFIGURED: &str = "Updates are not configured in this build.";

/// Whether this build can update itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    /// Nothing that can be replaced (the Windows zip, a build from source): updates are downloaded by
    /// hand from the releases page.
    Unsupported,
    /// Built without a public key.
    NotConfigured,
    Ready,
}

pub fn availability(supported: bool, pubkey: &str) -> Availability {
    if !supported {
        Availability::Unsupported
    } else if pubkey.trim().is_empty() {
        Availability::NotConfigured
    } else {
        Availability::Ready
    }
}

pub fn this_build() -> Availability {
    availability(cfg!(target_os = "macos") || packaged(tauri::utils::platform::bundle_type()), UPDATER_PUBKEY)
}

/// Whether a copy from this package can be replaced by the updater. The bundler writes the package type into
/// the program; without it the program was not installed from a package (on macOS the app bundle is looked
/// at instead, see `imp::replaceable`).
fn packaged(bundle: Option<BundleType>) -> bool {
    matches!(bundle, Some(BundleType::Nsis | BundleType::Deb | BundleType::AppImage))
}

/// True when `remote` is a newer release than `current` (semver, a leading `v` allowed):
/// 1.0.0-beta.1 < 1.0.0-beta.2 < 1.0.0 < 1.0.1. Build metadata is ignored, and anything
/// that does not parse is never an update.
pub fn is_newer(current: &str, remote: &str) -> bool {
    let parse = |s: &str| {
        semver::Version::parse(s.trim().trim_start_matches('v')).ok().map(|mut v| {
            v.build = semver::BuildMetadata::EMPTY;
            v
        })
    };
    match (parse(current), parse(remote)) {
        (Some(c), Some(r)) => r > c,
        _ => false,
    }
}

/// Where an installation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Phase {
    Idle = 0,
    /// Downloading and checking the signature; the VPN is untouched.
    Downloading = 1,
    /// Stopping the VPN the way Quit does.
    Stopping = 2,
    /// Replacing the app.
    Installing = 3,
    /// Installed; the app restarts into the new version.
    Restarting = 4,
}

impl Phase {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Phase::Downloading,
            2 => Phase::Stopping,
            3 => Phase::Installing,
            4 => Phase::Restarting,
            _ => Phase::Idle,
        }
    }
}

/// One installation at a time.
pub struct InstallGate(AtomicU8);

impl InstallGate {
    pub const fn new() -> Self {
        Self(AtomicU8::new(Phase::Idle as u8))
    }

    pub fn phase(&self) -> Phase {
        Phase::from_u8(self.0.load(Ordering::SeqCst))
    }

    /// Starts an installation; `None` while another one runs (or the app restarts after one).
    pub fn begin(&self) -> Option<Ticket<'_>> {
        self.0
            .compare_exchange(Phase::Idle as u8, Phase::Downloading as u8, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| Ticket { gate: self, done: false })
    }
}

/// A running installation. Dropped before [`Ticket::finish`] (an error), the gate opens again.
pub struct Ticket<'a> {
    gate: &'a InstallGate,
    done: bool,
}

impl Ticket<'_> {
    pub fn set(&self, phase: Phase) {
        self.gate.0.store(phase as u8, Ordering::SeqCst);
    }

    /// Installed: the gate stays closed until the process is gone.
    pub fn finish(mut self) {
        self.set(Phase::Restarting);
        self.done = true;
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.set(Phase::Idle);
        }
    }
}

/// An update that the last check found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Available {
    pub version: String,
    pub notes: Option<String>,
    /// `YYYY-MM-DD`.
    pub date: Option<String>,
}

#[derive(Default)]
struct LastCheck {
    checked: bool,
    available: Option<Available>,
    error: Option<String>,
}

/// What the UI shows in Settings → Updates.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateStatus {
    availability: Availability,
    current_version: String,
    releases_page: &'static str,
    /// A check finished in this session.
    checked: bool,
    available: Option<Available>,
    /// The last check failed.
    error: Option<String>,
    phase: Phase,
}

/// Managed state: the last check and the installation gate.
pub struct Updates {
    last: std::sync::Mutex<LastCheck>,
    gate: InstallGate,
}

impl Default for InstallGate {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for Updates {
    fn default() -> Self {
        Self::new()
    }
}

impl Updates {
    pub fn new() -> Self {
        Self { last: std::sync::Mutex::new(LastCheck::default()), gate: InstallGate::new() }
    }

    fn record(&self, result: &Result<Option<Available>, String>) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(found) => {
                last.checked = true;
                last.available = found.clone();
                last.error = None;
            }
            Err(e) => last.error = Some(e.clone()),
        }
    }

    /// A failed installation: shown in Settings → Updates until the next check.
    fn record_install_error(&self, e: &str) {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).error = Some(e.to_string());
    }

    fn status(&self, app: &AppHandle) -> UpdateStatus {
        let last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        UpdateStatus {
            availability: this_build(),
            current_version: app.package_info().version.to_string(),
            releases_page: RELEASES_PAGE,
            checked: last.checked,
            available: last.available.clone(),
            error: last.error.clone(),
            phase: self.gate.phase(),
        }
    }
}

/// Payload of the `update-progress` event.
#[derive(Clone, Serialize)]
struct Progress {
    phase: Phase,
    downloaded: u64,
    total: Option<u64>,
}

fn emit_progress(app: &AppHandle, phase: Phase, downloaded: u64, total: Option<u64>) {
    let _ = app.emit("update-progress", Progress { phase, downloaded, total });
}

/// The plugin: needs `plugins.updater` in tauri.conf.json (its config does not
/// deserialize without one); the key and endpoint are set in code, see [`UPDATER_PUBKEY`].
pub fn register(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.plugin(tauri_plugin_updater::Builder::new().build())
}

/// The last check, without a request.
#[tauri::command]
pub async fn update_status(app: AppHandle) -> Result<UpdateStatus, String> {
    Ok(app.state::<Updates>().status(&app))
}

/// Asks GitHub for the latest release. Not configured or not supported: no request, only the status.
#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<UpdateStatus, String> {
    let updates = app.state::<Updates>();
    if this_build() != Availability::Ready {
        return Ok(updates.status(&app));
    }
    let result = imp::find(&app).await.map(|u| u.as_ref().map(imp::describe));
    updates.record(&result);
    result?;
    Ok(updates.status(&app))
}

/// Downloads the update, checks its signature, quits for the restart (the VPN stops like on Quit,
/// except that a kill switch block is kept), installs it and restarts the app.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    if this_build() == Availability::Unsupported {
        return Err(format!("Download new versions of Veil from {RELEASES_PAGE}"));
    }
    if this_build() != Availability::Ready {
        return Err(NOT_CONFIGURED.into());
    }
    let updates = app.state::<Updates>();
    let ticket = updates.gate.begin().ok_or("An update is already being installed.")?;
    match imp::install(&app, &ticket).await {
        Ok(()) => {
            ticket.finish();
            Ok(())
        }
        Err(e) => {
            tracing::warn!("update not installed: {e}");
            // From `Stopping` on the VPN was let go for the restart (`Core::prepare_restart`) under
            // the core lock, which `install` released when it returned.
            let vpn_stopped = matches!(updates.gate.phase(), Phase::Stopping | Phase::Installing);
            drop(ticket);
            emit_progress(&app, Phase::Idle, 0, None);
            // Settings → Updates keeps showing it (not only the toast).
            updates.record_install_error(&e);
            if vpn_stopped {
                // The VPN is off now (a standby too): the tray, the window and the panel
                // must say so, and the error stays until the next connection.
                app.state::<Mutex<Core>>().lock().await.set_error(e.clone());
                crate::update_tray(&app).await; // also emits `state-changed`
            }
            let _ = app.emit("update-status", ());
            Err(e)
        }
    }
}

#[tauri::command]
pub async fn set_check_updates(core: State<'_, Mutex<Core>>, enabled: bool) -> Result<(), String> {
    core.lock().await.set_check_updates(enabled).map_err(|e| format!("{e:#}"))
}

/// Once per start, quietly: the UI shows a small "Update available" in the header, nothing pops up.
pub fn spawn_startup_check(app: &AppHandle) {
    if this_build() != Availability::Ready {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(imp::STARTUP_CHECK_DELAY).await;
        if !app.state::<Mutex<Core>>().lock().await.state.settings.check_updates {
            return;
        }
        let result = imp::find(&app).await.map(|u| u.as_ref().map(imp::describe));
        match &result {
            Ok(Some(a)) => tracing::info!("update available: {}", a.version),
            Ok(None) => tracing::info!("no update available"),
            Err(e) => tracing::info!("update check failed: {e}"),
        }
        app.state::<Updates>().record(&result);
        let _ = app.emit("update-status", ());
    });
}

mod imp {
    #[cfg(not(windows))]
    use std::path::Path;
    #[cfg(target_os = "macos")]
    use std::path::PathBuf;
    use std::time::Duration;

    use tauri::{AppHandle, Manager};
    use tauri_plugin_updater::{Error, Update, Updater, UpdaterExt};
    use tokio::sync::Mutex;

    use super::{Available, Phase, Ticket, UPDATE_ENDPOINT, UPDATER_PUBKEY, emit_progress, is_newer};
    use crate::core::Core;

    const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
    const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
    pub const STARTUP_CHECK_DELAY: Duration = Duration::from_secs(10);
    /// How long the update waits for a running action (connecting, say) to finish.
    const CORE_WAIT: Duration = Duration::from_secs(10);
    const CONNECTING_MSG: &str = "Veil is connecting. Install the update when it has finished.";
    const BUSY: &str = "Veil is busy (connecting or updating). Try again when it has finished.";
    const WAITS_FOR_VPN_MSG: &str = "The update waits for the VPN connection. With the kill switch on, the update downloads \
         through the VPN: connect, then install the update.";
    const PERMISSION_DENIED: &str = "Administrator permission was denied or the password prompt was cancelled, so the update was not installed. \
         Try again, or install the update by hand from the releases page.";

    fn updater(app: &AppHandle) -> Result<Updater, String> {
        let url: tauri::Url = UPDATE_ENDPOINT.parse().map_err(|e| format!("bad update URL: {e}"))?;
        app.updater_builder()
            .pubkey(UPDATER_PUBKEY)
            .endpoints(vec![url])
            .map_err(|e| explain(&e))?
            .timeout(CHECK_TIMEOUT)
            .version_comparator(|current, release| is_newer(&current.to_string(), &release.version.to_string()))
            .build()
            .map_err(|e| explain(&e))
    }

    /// The newer release, if there is one.
    pub async fn find(app: &AppHandle) -> Result<Option<Update>, String> {
        let updater = updater(app)?;
        match tokio::time::timeout(CHECK_TIMEOUT + Duration::from_secs(5), updater.check()).await {
            Ok(r) => r.map_err(|e| explain(&e)),
            Err(_) => Err("Checking for updates timed out. Check your internet connection and try again.".into()),
        }
    }

    pub fn describe(u: &Update) -> Available {
        Available {
            version: u.version.clone(),
            notes: u.body.clone().filter(|n| !n.trim().is_empty()),
            date: u.date.map(|d| d.date().to_string()),
        }
    }

    /// Name of the package the helper saves an update under (its update folder).
    const PACKAGE_NAME: &str = if cfg!(target_os = "macos") {
        "Veil.app.tar.gz"
    } else if cfg!(windows) {
        "Veil-setup.exe"
    } else {
        "Veil-update"
    };

    /// With "updates direct" on: the helper downloads the package from GitHub (its three hosts
    /// only, as root; see `core::fetch_github`). The signature is checked with the plugin's own
    /// `verify`, the same check its `download` makes.
    async fn fetch_direct(update: &Update) -> Result<Vec<u8>, String> {
        let url = update.download_url.to_string();
        let fetch = tokio::task::spawn_blocking(move || crate::core::fetch_github(&url, PACKAGE_NAME));
        let bytes = tokio::time::timeout(DOWNLOAD_TIMEOUT, fetch)
            .await
            .map_err(|_| "The download timed out. Check your internet connection and try again.".to_string())?
            .map_err(|e| format!("Update failed: {e}"))?
            .map_err(|e| format!("{e:#}"))?;
        update.verify(&bytes).map_err(|e| explain(&e))?;
        Ok(bytes)
    }

    pub async fn install(app: &AppHandle, ticket: &Ticket<'_>) -> Result<(), String> {
        // Before anything is downloaded or stopped: can this copy of Veil be replaced at all?
        replaceable()?;
        let core = app.state::<Mutex<Core>>();
        // Never while a connection is being set up; other actions hold the core lock briefly.
        if crate::core::CONNECTING.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CONNECTING_MSG.into());
        }
        let direct = {
            let c = tokio::time::timeout(CORE_WAIT, core.lock()).await.map_err(|_| BUSY)?;
            // With the kill switch on, the download goes through the running VPN: the block refuses every other route.
            if c.update_waits_for_vpn() {
                return Err(WAITS_FOR_VPN_MSG.into());
            }
            c.state.settings.updates_direct
        };

        let mut update = find(app).await?.ok_or("Veil is already up to date.")?;
        update.timeout = Some(DOWNLOAD_TIMEOUT);
        tracing::info!("downloading update {}", update.version);
        emit_progress(app, Phase::Downloading, 0, None);
        let bytes = if direct {
            fetch_direct(&update).await?
        } else {
            let mut downloaded = 0u64;
            let mut shown = 0u64;
            tokio::time::timeout(
                DOWNLOAD_TIMEOUT,
                update.download(
                    |chunk, total| {
                        downloaded += chunk as u64;
                        if downloaded - shown >= 256 * 1024 || Some(downloaded) == total {
                            shown = downloaded;
                            emit_progress(app, Phase::Downloading, downloaded, total);
                        }
                    },
                    || {},
                ),
            )
            .await
            .map_err(|_| "The download timed out. Check your internet connection and try again.".to_string())?
            .map_err(|e| explain(&e))?
        };
        let downloaded = bytes.len() as u64;

        // The package is here and its signature checked (`download` verifies it): only now
        // quit for the restart, and keep the core locked from here to the restart, so nothing
        // connects in between. `prepare_restart` stops nothing while the kill switch is on.
        let mut c = tokio::time::timeout(CORE_WAIT, core.lock()).await.map_err(|_| BUSY)?;
        // `Stopping` only once the lock is held: from here on the VPN is touched (see the
        // error arm of `install_update`).
        ticket.set(Phase::Stopping);
        emit_progress(app, Phase::Stopping, downloaded, None);
        let was_on = c.is_connected() || c.is_standby();
        tracing::info!("update {}: quitting for the restart", update.version);
        let kept = c.prepare_restart().await;
        let _ = tokio::task::spawn_blocking(veil_sysproxy::tun_cleanup_own).await;
        // The helper still holding a tunnel is a problem only when nothing was kept for it to end.
        if !kept && tun_still_up().await {
            let msg = "The TUN helper still has a tunnel up, so the update was not installed. Quit Veil and try again.";
            return Err(failed_after_quit(&mut c, was_on, kept, msg.into()).await);
        }

        ticket.set(Phase::Installing);
        emit_progress(app, Phase::Installing, downloaded, None);
        let version = update.version.clone();
        // On Windows a started installer ends this process inside `install`, and starts the new app.
        match tokio::task::spawn_blocking(move || install_package(&update, bytes)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(failed_after_quit(&mut c, was_on, kept, e).await),
            Err(e) => return Err(failed_after_quit(&mut c, was_on, kept, format!("Update failed: {e}")).await),
        }

        tracing::info!("update {version} installed: restarting");
        ticket.set(Phase::Restarting);
        emit_progress(app, Phase::Restarting, downloaded, None);
        // Stays locked until the process is gone (see the restart arm of `RunEvent::ExitRequested`).
        std::mem::forget(c);
        app.request_restart();
        Ok(())
    }

    /// Replaces the installed app with the package, whose signature was checked.
    fn install_package(update: &Update, bytes: Vec<u8>) -> Result<(), String> {
        // The plugin would ask for the user's password itself when the system's prompt is refused.
        #[cfg(target_os = "linux")]
        if tauri::utils::platform::bundle_type() == Some(super::BundleType::Deb) {
            return match veil_helper::install_deb(&bytes) {
                Ok(true) => Ok(()),
                Ok(false) => Err(PERMISSION_DENIED.into()),
                Err(e) => Err(format!("Update failed: {e:#}")),
            };
        }
        update.install(bytes).map_err(|e| explain(&e))
    }

    /// Before anything is downloaded or stopped: can this copy of Veil be replaced at all?
    #[cfg(target_os = "macos")]
    fn replaceable() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("Update failed: cannot find Veil's own path ({e})."))?;
        probe_volume(&replaceable_bundle(&exe)?)
    }

    /// The installer asks for administrator permission itself.
    #[cfg(windows)]
    fn replaceable() -> Result<(), String> {
        Ok(())
    }

    /// An AppImage is replaced in its folder, with the user's own rights; a .deb by the package manager.
    #[cfg(target_os = "linux")]
    fn replaceable() -> Result<(), String> {
        if tauri::utils::platform::bundle_type() != Some(super::BundleType::AppImage) {
            return Ok(());
        }
        let file = std::env::var_os("APPIMAGE").ok_or("Veil cannot find its own AppImage file, so it cannot update itself.")?;
        replaceable_file(Path::new(&file))
    }

    /// Whether the user may replace `file`: probed with a new file next to it, removed right away.
    #[cfg(target_os = "linux")]
    pub fn replaceable_file(file: &Path) -> Result<(), String> {
        let dir = file.parent().ok_or("Veil cannot find its own folder, so it cannot update itself.")?;
        let probe = dir.join(format!(".veil-update-probe-{}", std::process::id()));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(e) => Err(format!(
                "Veil cannot replace itself in {} ({e}). Download the new version from the releases page instead.",
                dir.display()
            )),
        }
    }

    #[cfg(target_os = "macos")]
    const MOVE_TO_APPLICATIONS: &str =
        "Move Veil to the Applications folder (drag it there in Finder), open it from there and try again, \
         or install the update by hand from the releases page.";

    /// The `.app` bundle that `exe` (`current_exe`) runs from, if the updater can replace it:
    /// `<bundle>.app/Contents/MacOS/<exe>`, and not a copy that macOS runs from a randomized
    /// read-only location (App Translocation: an app opened from Downloads without moving it).
    #[cfg(target_os = "macos")]
    pub fn replaceable_bundle(exe: &Path) -> Result<PathBuf, String> {
        if exe.components().any(|c| c.as_os_str() == "AppTranslocation") {
            return Err(format!(
                "macOS runs this copy of Veil from a temporary read-only location (App Translocation), so it cannot update itself. {MOVE_TO_APPLICATIONS}"
            ));
        }
        let macos = exe.parent().filter(|p| p.file_name().is_some_and(|n| n == "MacOS"));
        let contents = macos.and_then(Path::parent).filter(|p| p.file_name().is_some_and(|n| n == "Contents"));
        let bundle = contents
            .and_then(Path::parent)
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
            .filter(|p| p.parent().is_some());
        bundle.map(Path::to_path_buf).ok_or_else(|| {
            format!("This copy of Veil does not run from an app bundle ({}), so it cannot update itself.", exe.display())
        })
    }

    /// The folder that holds the bundle must not be on a read-only volume (a disk image, say).
    /// A folder that is only not writable for this user is fine: macOS then asks for an
    /// administrator password. Probed with a file that is removed right away.
    #[cfg(target_os = "macos")]
    fn probe_volume(bundle: &Path) -> Result<(), String> {
        let Some(dir) = bundle.parent() else { return Ok(()) };
        let probe = dir.join(format!(".veil-update-probe-{}", std::process::id()));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem => Err(format!(
                "Veil is on a read-only disk ({}), so it cannot update itself. {MOVE_TO_APPLICATIONS}",
                dir.display()
            )),
            // Not writable for this user (the installer asks for a password), or the probe
            // name is taken: the installation itself decides.
            Err(_) => Ok(()),
        }
    }

    /// The helper (if installed and running) still carries a TUN session.
    async fn tun_still_up() -> bool {
        let query = tokio::task::spawn_blocking(veil_helper::status);
        matches!(tokio::time::timeout(Duration::from_secs(10), query).await, Ok(Ok(Ok(s))) if s.running)
    }

    /// The message for an update that failed after the app quit for the restart. When the block
    /// was kept the app goes on running, so the tunnel is started again on standby first: Start
    /// replaces the rules in one step, and nothing is stopped. The message says what is known.
    async fn failed_after_quit(c: &mut Core, was_on: bool, kept: bool, msg: String) -> String {
        if !was_on {
            return msg;
        }
        if !kept {
            return format!("{msg} The VPN was turned off; connect again.");
        }
        c.start_in_standby().await;
        if c.is_standby() {
            format!("{msg} The VPN is on standby, so the kill switch blocks traffic; connect again.")
        } else {
            format!("{msg} The VPN is off, and Veil could not confirm the kill switch block; connect again.")
        }
    }

    /// Plain-English errors for the UI.
    pub fn explain(e: &Error) -> String {
        match e {
            Error::Reqwest(_) | Error::Network(_) => {
                format!("Could not reach GitHub. Check your internet connection and try again. ({e})")
            }
            Error::ReleaseNotFound => "No update information was found on GitHub. Try again later.".into(),
            Error::TargetNotFound(_) | Error::TargetsNotFound(_) => "The latest release has no package for this copy of Veil.".into(),
            Error::Minisign(_)
            | Error::Base64(_)
            | Error::SignatureUtf8(_)
            | Error::SignedVersionMismatch { .. }
            | Error::MissingSignedVersion => {
                "The update's signature is not valid, so it was not installed. Download Veil from the releases page instead.".into()
            }
            // A cancelled password or administrator prompt also ends up as `Io(PermissionDenied)`.
            Error::AuthenticationFailed => PERMISSION_DENIED.into(),
            Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => PERMISSION_DENIED.into(),
            Error::PreviousAppNotRestored(path) => format!(
                "The update failed and the previous Veil was left at {}. Move it back to Applications.",
                path.display()
            ),
            Error::TempDirNotOnSameMountPoint => {
                "Veil cannot update itself on this disk. Install the update by hand from the releases page.".into()
            }
            Error::Serialization(_) | Error::Semver(_) | Error::UrlParse(_) => {
                "The update information on GitHub is malformed. Try again later.".into()
            }
            other => format!("Update failed: {other}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_semver_with_prereleases() {
        assert!(is_newer("1.0.0-beta.1", "1.0.0-beta.2"));
        assert!(is_newer("1.0.0-beta.2", "1.0.0"));
        assert!(is_newer("1.0.0-beta.9", "1.0.0-beta.10"));
        assert!(is_newer("1.0.0", "1.0.1"));
        assert!(is_newer("1.0.0", "v1.1.0"));
        assert!(!is_newer("1.0.0-beta.2", "1.0.0-beta.1"));
        assert!(!is_newer("1.0.0", "1.0.0-beta.3"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("1.0.0", "1.0.0+other-build"));
        assert!(!is_newer("1.0.0", "latest"));
        assert!(!is_newer("garbage", "2.0.0"));
    }

    #[test]
    fn availability_needs_a_package_and_a_key() {
        assert_eq!(availability(false, "key"), Availability::Unsupported);
        assert_eq!(availability(true, ""), Availability::NotConfigured);
        assert_eq!(availability(true, "  \n"), Availability::NotConfigured);
        assert_eq!(availability(true, "RWQ..."), Availability::Ready);
        // The Windows zip and builds from source carry no package type.
        for (bundle, expected) in [
            (None, false),
            (Some(BundleType::Nsis), true),
            (Some(BundleType::Deb), true),
            (Some(BundleType::AppImage), true),
            // Not published.
            (Some(BundleType::Msi), false),
            (Some(BundleType::Rpm), false),
        ] {
            assert_eq!(packaged(bundle), expected);
        }
        // The shipped build has its key (a base64 minisign key file: "untrusted comment:" …):
        // updates are on where they are supported, and nowhere else. A test is no package.
        assert!(UPDATER_PUBKEY.starts_with("dW50cnVzdGVkIGNvbW1lbnQ6"));
        let expected = if cfg!(target_os = "macos") { Availability::Ready } else { Availability::Unsupported };
        assert_eq!(this_build(), expected);
        assert_eq!(serde_json::to_value(Availability::NotConfigured).unwrap(), "not_configured");
    }

    #[test]
    fn endpoint_is_https_github() {
        assert!(UPDATE_ENDPOINT.starts_with("https://github.com/orioshavfx/Veil/releases/latest/download/"));
        assert!(RELEASES_PAGE.starts_with("https://github.com/"));
    }

    #[test]
    fn one_installation_at_a_time() {
        let gate = InstallGate::new();
        assert_eq!(gate.phase(), Phase::Idle);
        let t = gate.begin().expect("first");
        assert_eq!(gate.phase(), Phase::Downloading);
        assert!(gate.begin().is_none(), "a second installation must not start");
        t.set(Phase::Installing);
        assert!(gate.begin().is_none());
        // A failure (the ticket dropped) opens the gate again.
        drop(t);
        assert_eq!(gate.phase(), Phase::Idle);
        let t = gate.begin().expect("after a failure");
        // Installed: closed for good, the app is restarting.
        t.finish();
        assert_eq!(gate.phase(), Phase::Restarting);
        assert!(gate.begin().is_none());
    }

    #[test]
    fn last_check_is_recorded() {
        let u = Updates::new();
        let found = Available { version: "1.0.0".into(), notes: None, date: None };
        u.record(&Ok(Some(found.clone())));
        {
            let l = u.last.lock().unwrap();
            assert!(l.checked && l.error.is_none());
            assert_eq!(l.available.as_ref(), Some(&found));
        }
        u.record(&Err("offline".into()));
        assert_eq!(u.last.lock().unwrap().error.as_deref(), Some("offline"));
        u.record(&Ok(None));
        let l = u.last.lock().unwrap();
        assert!(l.available.is_none() && l.error.is_none());
    }

    /// The manifest that app/tools/make-latest-json.py writes, read by the plugin's own parser.
    #[test]
    fn latest_json_names_a_package_for_each_system() {
        use tauri_plugin_updater::RemoteRelease;
        let json = r#"{
          "version": "1.0.0-beta.2",
          "notes": "Fixes",
          "pub_date": "2026-11-14T12:00:00Z",
          "platforms": {
            "darwin-aarch64": {
              "signature": "dW50cnVzdGVkIGNvbW1lbnQ=",
              "url": "https://github.com/orioshavfx/Veil/releases/download/v1.0.0-beta.2/Veil.app.tar.gz"
            },
            "windows-x86_64-nsis": {
              "signature": "d2lu",
              "url": "https://github.com/orioshavfx/Veil/releases/download/v1.0.0-beta.2/Veil-windows-x64-setup.exe"
            }
          }
        }"#;
        let r: RemoteRelease = serde_json::from_str(json).unwrap();
        assert!(is_newer("1.0.0-beta.1", &r.version.to_string()));
        assert_eq!(
            r.download_url("darwin-aarch64").unwrap().as_str(),
            "https://github.com/orioshavfx/Veil/releases/download/v1.0.0-beta.2/Veil.app.tar.gz"
        );
        assert_eq!(r.signature("darwin-aarch64").unwrap(), "dW50cnVzdGVkIGNvbW1lbnQ=");
        assert!(r.download_url("windows-x86_64-nsis").unwrap().as_str().ends_with("/Veil-windows-x64-setup.exe"));
        assert!(r.download_url("darwin-x86_64").is_err());
        assert!(r.pub_date.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_appimage_needs_a_writable_folder() {
        let dir = std::env::temp_dir().join(format!("veil-upd-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("Veil.AppImage");
        assert_eq!(imp::replaceable_file(&file), Ok(()));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the probe is removed");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(imp::replaceable_file(&file).unwrap_err().contains("releases page"));
    }

    #[test]
    fn errors_are_explained() {
        use tauri_plugin_updater::Error;
        let perm = Error::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "x"));
        assert!(imp::explain(&perm).contains("password prompt was cancelled"));
        assert_eq!(imp::explain(&perm), imp::explain(&Error::AuthenticationFailed));
        assert!(imp::explain(&Error::MissingSignedVersion).contains("signature is not valid"));
        assert!(imp::explain(&Error::TargetsNotFound(vec!["darwin-aarch64".into()])).contains("no package"));
        assert!(imp::explain(&Error::ReleaseNotFound).contains("GitHub"));
        assert!(imp::explain(&Error::Network("503".into())).contains("internet connection"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn only_a_regular_app_bundle_is_replaced() {
        use std::path::Path;
        let ok = imp::replaceable_bundle(Path::new("/Applications/Veil.app/Contents/MacOS/veil-app")).unwrap();
        assert_eq!(ok, Path::new("/Applications/Veil.app"));
        let translocated = Path::new("/private/var/folders/x/T/AppTranslocation/ABC/d/Veil.app/Contents/MacOS/veil-app");
        assert!(imp::replaceable_bundle(translocated).unwrap_err().contains("App Translocation"));
        assert!(imp::replaceable_bundle(Path::new("/Users/me/target/release/veil-app")).unwrap_err().contains("app bundle"));
        assert!(imp::replaceable_bundle(Path::new("/x/Veil/Contents/MacOS/veil-app")).is_err());
    }
}
