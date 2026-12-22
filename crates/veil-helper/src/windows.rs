//! Windows: the client side of the helper service, and its installer and uninstaller.
//!
//! The app talks to the service over the named pipe `\\.\pipe\dev.veil.helper`, one JSON line per side.
//! Installing and removing the service needs administrator rights, so the app starts `veil-helper.exe`
//! with `--install --sid <SID>` or `--uninstall` through "runas" (one UAC prompt) and waits for it. Veil's own
//! installer runs `--upgrade` (an installed service gets the new files, for the same user) and `--uninstall`.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

use crate::windows_native::{self as native, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use crate::windows_plan::{self as plan, InstallStep, UninstallStep};
use crate::{Request, Response, VERSION, is_current, killswitch, status};

/// How long a request may take before the app gives up (the Unix client uses the same bound).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a stop may take before the install or uninstall fails.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the app waits for the freshly started helper to answer.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends one request over the pipe and waits for the response.
pub fn call(req: &Request) -> Result<Response> {
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    let pipe = open_pipe()?;
    // The exchange runs on its own thread so that a silent helper cannot hold the caller forever. A
    // thread left behind ends with the process.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(exchange(pipe, &line));
    });
    let text = match rx.recv_timeout(CALL_TIMEOUT) {
        Ok(text) => text?,
        Err(_) => bail!("the TUN helper did not answer"),
    };
    let resp: Response = serde_json::from_str(&text).context(
        "bad response from the TUN helper (it may belong to another version of Veil; connect again to reinstall it)",
    )?;
    if let Response::Error { message } = &resp {
        bail!("{}", crate::error_text(message));
    }
    Ok(resp)
}

fn exchange(mut pipe: File, line: &[u8]) -> Result<String> {
    pipe.write_all(line)?;
    let mut reader = BufReader::new(pipe);
    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    Ok(resp)
}

/// Opens the pipe and checks that the process at the other end is the helper service's own process. A
/// different process that took the pipe name first is refused (the service's pipe is created first, with
/// FIRST_PIPE_INSTANCE, so a squatter can only come after a crash).
fn open_pipe() -> Result<File> {
    let name = native::wide(plan::PIPE_NAME);
    for _ in 0..3 {
        // The client identifies itself only; the server cannot impersonate it through this handle.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            match native::last_error_code() {
                ERROR_PIPE_BUSY => {
                    unsafe {
                        WaitNamedPipeW(name.as_ptr(), 2000);
                    }
                    continue;
                }
                ERROR_FILE_NOT_FOUND => bail!("helper is not running"),
                code => bail!("cannot reach the TUN helper (Windows error {code})"),
            }
        }
        // SAFETY: `h` is a fresh handle that nothing else owns.
        let file = unsafe { File::from_raw_handle(h) };
        let server = native::pipe_server_pid(h).context("helper is not running")?;
        let expected = native::service_pid(plan::SERVICE_NAME).context("helper is not running")?;
        if server != expected {
            bail!("the pipe is not served by the Veil helper service");
        }
        return Ok(file);
    }
    bail!("the TUN helper is busy")
}

/// The program folder of the installed helper: `%ProgramFiles%\Veil\Helper`.
fn installed_dir() -> PathBuf {
    program_files_dir().join(plan::INSTALL_SUBDIR)
}

pub fn installed_exe() -> PathBuf {
    installed_dir().join(plan::EXE_NAME)
}

/// The helper's own state folder: `%ProgramData%\Veil\helper`.
pub fn state_dir() -> PathBuf {
    program_data_dir().join(plan::STATE_SUBDIR)
}

fn program_files_dir() -> PathBuf {
    // ProgramW6432 names the 64-bit folder also when a 32-bit program (Veil's installer) started this one.
    std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
}

fn program_data_dir() -> PathBuf {
    std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
}

/// Installs (or upgrades) the service. The installer runs elevated, from the app folder, with the SID of the
/// installing user; this call starts it with "runas" and waits for the answer. A declined prompt is an error,
/// and nothing is started.
pub fn install(helper_binary: &Path) -> Result<()> {
    if !helper_binary.exists() {
        bail!("helper binary not found at {}", helper_binary.display());
    }
    let sid = native::current_user_sid()?;
    let Some(code) = native::run_elevated_wait(helper_binary, &format!("--install --sid {sid}"))? else {
        bail!(
            "Administrator permission was declined, so Veil's helper was not installed; TUN mode cannot start without it. \
             Connect again and approve the prompt."
        );
    };
    if code != 0 {
        let folder = helper_binary.parent().unwrap_or(helper_binary);
        bail!("{}", plan::install_failure(code, &folder.to_string_lossy()));
    }
    for _ in 0..(RESPONSE_TIMEOUT.as_millis() / 100) {
        if is_current(helper_binary) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    match status() {
        Ok(s) => bail!("helper {} is running instead of {VERSION}", s.version),
        Err(e) => bail!("helper was installed but does not respond: {e:#}"),
    }
}

/// Removes the service and its files. The uninstaller runs elevated from the installed copy.
pub fn uninstall() -> Result<()> {
    let exe = installed_exe();
    if !exe.exists() {
        if native::service_installed(plan::SERVICE_NAME)? {
            bail!("the helper files are missing; reinstall the helper, then remove it");
        }
        return Ok(());
    }
    match native::run_elevated_wait(&exe, "--uninstall")? {
        Some(0) => Ok(()),
        Some(code) => bail!("uninstall failed (exit code {code})"),
        None => bail!("cancelled by user"),
    }
}

/// The installer refuses the folder it runs from (exit code [`plan::EXIT_UNSAFE_FOLDER`]).
#[derive(Debug)]
pub struct UnsafeFolder(String);

impl std::fmt::Display for UnsafeFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsafeFolder {}

/// `veil-helper.exe --upgrade`: run elevated by Veil's installer. Gives an installed service the files next to
/// this one, for the user it was installed for. Without a service there is nothing to do: the first TUN
/// connection installs it.
pub fn upgrade_elevated() -> Result<()> {
    let Some(bin) = native::service_command_line(plan::SERVICE_NAME)? else {
        return Ok(());
    };
    let sid = plan::sid_in_bin_path(&bin).context("the installed service has an unexpected command line")?;
    install_elevated(sid)
}

/// `veil-helper.exe --rescue`: run elevated, by hand or by veil-rescue.ps1. Opens the network whatever state the
/// kill switch is in. The service stays installed but stopped; the next TUN connection starts it again.
pub fn rescue_elevated() -> Result<()> {
    if let Err(e) = native::stop_and_wait(plan::SERVICE_NAME, STOP_TIMEOUT) {
        eprintln!("veil-helper: the service does not stop: {e:#}");
    }
    lift_block()
}

/// Removes the cache of "block after reboot" and everything Veil has in the Windows Filtering Platform.
fn lift_block() -> Result<()> {
    match std::fs::remove_file(killswitch::persist_path()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("cannot remove killswitch.json"),
    }
    killswitch::wfp::remove_everything().context("cannot remove the kill switch filters")
}

/// `veil-helper.exe --install --sid <SID>`: run elevated. Runs the install steps in plan order.
pub fn install_elevated(sid: &str) -> Result<()> {
    if !plan::valid_sid(sid) {
        bail!("not a SID: {sid}");
    }
    let source = std::env::current_exe().context("cannot find the helper binary")?;
    let source_dir = source.parent().context("the helper binary has no folder")?;
    // Before anything is copied: a folder that ordinary users can write to would let them swap the
    // binary that runs here as administrator.
    check_source_folder(source_dir)?;
    let dll_source = source_dir.join(plan::DLL_NAME);
    if !dll_source.is_file() {
        bail!("{} is missing next to the helper", plan::DLL_NAME);
    }
    let dir = installed_dir();
    let exe = dir.join(plan::EXE_NAME);
    if source
        .to_string_lossy()
        .eq_ignore_ascii_case(&exe.to_string_lossy())
    {
        bail!("run the installer from the app folder, not from the installed copy");
    }
    let bin = plan::service_bin_path(&exe.to_string_lossy(), sid).map_err(anyhow::Error::msg)?;
    for step in plan::install_steps() {
        match step {
            InstallStep::StopExisting => native::stop_and_wait(plan::SERVICE_NAME, STOP_TIMEOUT)?,
            InstallStep::PrepareDirs => prepare_dirs(&dir)?,
            InstallStep::WriteFiles => write_files(&source, &dll_source, &dir)?,
            InstallStep::ConfigureService => {
                native::create_or_configure(
                    plan::SERVICE_NAME,
                    plan::SERVICE_DISPLAY_NAME,
                    &bin,
                    plan::SERVICE_DEPENDENCY,
                )?;
            }
            InstallStep::FailureActions => {
                native::set_failure_actions(
                    plan::SERVICE_NAME,
                    plan::FAILURE_RESET_SECS,
                    &plan::FAILURE_RESTART_MS,
                )?;
            }
            InstallStep::ServiceSidType => native::set_sid_unrestricted(plan::SERVICE_NAME)?,
            InstallStep::StartService => native::start_service(plan::SERVICE_NAME)?,
        }
    }
    Ok(())
}

/// Refuses to install from `dir` unless its owner and access list keep ordinary users out of it.
fn check_source_folder(dir: &Path) -> Result<()> {
    let (owner, dacl) = native::folder_security(dir)?;
    let entries: Option<Vec<(&str, u32)>> = dacl.as_ref().map(|list| {
        list.iter()
            .map(|(sid, mask)| (sid.as_str(), *mask))
            .collect()
    });
    plan::source_folder_refusal(&owner, entries.as_deref())
        .map_err(|why| UnsafeFolder(format!("refusing to install from {}: {why}", dir.display())).into())
}

/// The folders: the install folder inherits the admin-only ACL of Program Files; the state folders carry the
/// protected DACLs from `plan`.
fn prepare_dirs(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    if dir.exists() {
        native::reject_reparse(dir)?;
    } else {
        std::fs::create_dir(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let state = state_dir();
    if let Some(parent) = state.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    native::ensure_protected_dir(&state, plan::STATE_DIR_SDDL)?;
    native::ensure_protected_dir(&state.join(plan::GEO_SUBDIR), plan::STATE_DIR_SDDL)?;
    native::ensure_protected_dir(&state.join(plan::UPDATE_SUBDIR), plan::UPDATE_DIR_SDDL)?;
    Ok(())
}

/// Copies the executable and wintun.dll next to their final names (through temporary files in the same
/// folder), then moves each into place. The service is stopped before this runs.
fn write_files(source_exe: &Path, source_dll: &Path, dir: &Path) -> Result<()> {
    let pid = std::process::id();
    let stage = |name: &str| dir.join(format!(".{name}.{pid}.tmp"));
    let (tmp_exe, tmp_dll) = (stage(plan::EXE_NAME), stage(plan::DLL_NAME));
    let result = (|| -> Result<()> {
        std::fs::copy(source_exe, &tmp_exe).context("cannot copy the helper binary")?;
        std::fs::copy(source_dll, &tmp_dll).context("cannot copy wintun.dll")?;
        native::move_replace(&tmp_exe, &dir.join(plan::EXE_NAME))?;
        native::move_replace(&tmp_dll, &dir.join(plan::DLL_NAME))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_exe);
        let _ = std::fs::remove_file(&tmp_dll);
    }
    result
}

/// `veil-helper.exe --uninstall`: run elevated. Runs the uninstall steps in plan order; a failure before
/// DeleteService stops the rest and leaves the service in place.
pub fn uninstall_elevated() -> Result<()> {
    let dir = installed_dir();
    for step in plan::uninstall_steps() {
        match step {
            UninstallStep::StopService => native::stop_and_wait(plan::SERVICE_NAME, STOP_TIMEOUT)?,
            UninstallStep::LiftBlock => {
                if let Err(e) = lift_block() {
                    // The service can still lift the block: leave it running.
                    let _ = native::start_service(plan::SERVICE_NAME);
                    return Err(e);
                }
            }
            UninstallStep::DeleteService => native::delete_service(plan::SERVICE_NAME)?,
            UninstallStep::RemoveFiles => remove_files(&dir)?,
            UninstallStep::RemoveStateDirs => {
                let state = state_dir();
                native::remove_tree_retry(&state)?;
                // The Veil folder goes only if nothing else is in it.
                if let Some(parent) = state.parent() {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
    }
    Ok(())
}

/// The executable (which may be the running process: then its removal waits for the restart) and
/// wintun.dll, then the install folder if it is empty.
fn remove_files(dir: &Path) -> Result<()> {
    for name in [plan::EXE_NAME, plan::DLL_NAME] {
        if native::delete_file_or_schedule(&dir.join(name))? {
            eprintln!("veil-helper: {name} is removed at the next restart");
        }
    }
    let _ = std::fs::remove_dir(dir);
    if let Some(parent) = dir.parent() {
        let _ = std::fs::remove_dir(parent);
    }
    Ok(())
}
