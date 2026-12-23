//! The Win32 calls the Windows helper makes, wrapped so the rest of the code deals in owned values and
//! `anyhow` errors: security descriptors and SIDs, the peer check of a pipe client, the service control
//! manager, protected folders, file moves and the registry lookup of a user's profile folder.
//!
//! Every wrapper that can fail reports the Windows error code it got. Nothing here keeps a handle
//! beyond its owner's lifetime.

#![allow(unsafe_code)]
// A HANDLE is a pointer to clippy, but nothing here reads through one: Windows checks it.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorDacl,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, RevertToSelf,
    SECURITY_ATTRIBUTES, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
    TokenIntegrityLevel, TokenUser, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, QueryServiceStatusEx, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_SID_INFO, SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    OpenThreadToken, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

// Win32 error codes the callers compare against (winerror.h).
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_SHARING_VIOLATION: u32 = 32;
pub const ERROR_PIPE_BUSY: u32 = 231;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_CANCELLED: u32 = 1223;
pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
pub const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

/// `FILE_ATTRIBUTE_REPARSE_POINT`: a symbolic link, junction or other reparse point.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// Opens the reparse point itself rather than what it points to.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// Integrity RID of Medium: below it (Low, AppContainer, untrusted) a client is refused.
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

/// Owned Win32 handle, closed on drop. A null or invalid handle is never stored.
pub struct Handle(HANDLE);

impl Handle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Memory from `LocalAlloc`, freed with `LocalFree` on drop.
struct LocalBox(*mut c_void);

impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// A SID that stays valid while this value lives.
pub struct Sid {
    _mem: LocalBox,
    ptr: *mut c_void,
}

impl Sid {
    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }
}

pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// The text of a NUL-terminated wide string; empty for a null pointer.
///
/// # Safety
/// `text` is null or points at a NUL-terminated string.
pub unsafe fn from_wide_ptr(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// The last Win32 error, as an error with the operation's name.
pub fn last_error(what: &str) -> anyhow::Error {
    let code = unsafe { GetLastError() };
    anyhow!("{what} failed (Windows error {code})")
}

pub fn last_error_code() -> u32 {
    unsafe { GetLastError() }
}

pub fn sid_from_string(sid: &str) -> Result<Sid> {
    let text = wide(sid);
    let mut ptr: *mut c_void = null_mut();
    if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut ptr) } == 0 {
        return Err(last_error("ConvertStringSidToSidW"));
    }
    Ok(Sid {
        _mem: LocalBox(ptr),
        ptr,
    })
}

/// The SID in its string form (`S-1-5-...`).
fn sid_to_string(ptr: *mut c_void) -> Result<String> {
    let mut text: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(ptr, &mut text) } == 0 {
        return Err(last_error("ConvertSidToStringSidW"));
    }
    let owned = LocalBox(text.cast());
    let out = unsafe { from_wide_ptr(text) };
    drop(owned);
    Ok(out)
}

/// Runs `GetTokenInformation` for `class` and returns the bytes in a buffer aligned for the structures
/// it holds.
fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<usize>> {
    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token, class, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_error("GetTokenInformation"));
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), needed, &mut needed) }
        == 0
    {
        return Err(last_error("GetTokenInformation"));
    }
    Ok(buf)
}

/// The SID of the account this process runs as, in string form.
pub fn current_user_sid() -> Result<String> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    let token = Handle(token);
    let buf = token_info(token.raw(), TokenUser)?;
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_to_string(user.User.Sid)
}

/// Whether the thread's current token (the client, while impersonating) is SYSTEM or `owner`, at Medium
/// integrity or above. Must run on the thread that is impersonating.
fn thread_token_verdict(owner: &Sid) -> Result<()> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err(last_error("OpenThreadToken"));
    }
    let token = Handle(token);
    let user_buf = token_info(token.raw(), TokenUser)?;
    let user = unsafe { &*(user_buf.as_ptr() as *const TOKEN_USER) };
    let sid = user.User.Sid;
    let system = unsafe { IsWellKnownSid(sid, WinLocalSystemSid) } != 0;
    let installer = unsafe { EqualSid(sid, owner.as_ptr()) } != 0;
    if !system && !installer {
        bail!("the client is not the installing user");
    }
    let label_buf = token_info(token.raw(), TokenIntegrityLevel)?;
    let label = unsafe { &*(label_buf.as_ptr() as *const TOKEN_MANDATORY_LABEL) };
    let count = unsafe { *GetSidSubAuthorityCount(label.Label.Sid) };
    if count == 0 {
        bail!("the client has no integrity level");
    }
    let rid = unsafe { *GetSidSubAuthority(label.Label.Sid, u32::from(count) - 1) };
    if rid < SECURITY_MANDATORY_MEDIUM_RID {
        bail!("the client runs at low integrity");
    }
    Ok(())
}

/// Impersonates the client of `pipe`, checks its token, and reverts. The revert happens on every path.
pub fn check_pipe_peer(pipe: HANDLE, owner: &Sid) -> Result<()> {
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(last_error("ImpersonateNamedPipeClient"));
    }
    let verdict = thread_token_verdict(owner);
    unsafe {
        RevertToSelf();
    }
    verdict
}

pub fn pipe_client_pid(pipe: HANDLE) -> Result<u32> {
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        return Err(last_error("GetNamedPipeClientProcessId"));
    }
    Ok(pid)
}

/// The process a client is connected to, as the server reports it.
pub fn pipe_server_pid(pipe: HANDLE) -> Result<u32> {
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(last_error("GetNamedPipeServerProcessId"));
    }
    Ok(pid)
}

/// Owns a security descriptor and the `SECURITY_ATTRIBUTES` that points at it.
pub struct SecurityAttributes {
    _sd: LocalBox,
    pub attrs: SECURITY_ATTRIBUTES,
}

/// Parses an SDDL string into security attributes (not inheritable).
pub fn security_from_sddl(sddl: &str) -> Result<SecurityAttributes> {
    let text = wide(sddl);
    let mut sd: *mut c_void = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    let sd = LocalBox(sd);
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    Ok(SecurityAttributes { _sd: sd, attrs })
}

/// Makes the folder at `path` (created if missing) carry exactly the protected DACL in `sddl`, and checks it
/// is a real folder and not a reparse point. The DACL is set on every call, so a folder changed by hand is
/// corrected the next time the helper uses it.
pub fn ensure_protected_dir(path: &Path, sddl: &str) -> Result<()> {
    let sa = security_from_sddl(sddl)?;
    let p = wide_path(path);
    if unsafe { CreateDirectoryW(p.as_ptr(), &sa.attrs) } == 0
        && last_error_code() != ERROR_ALREADY_EXISTS
    {
        return Err(last_error(&format!("create {}", path.display())));
    }
    reject_reparse(path)?;
    let meta =
        std::fs::metadata(path).map_err(|e| anyhow!("cannot read {}: {e}", path.display()))?;
    if !meta.is_dir() {
        bail!("{} is not a folder", path.display());
    }
    // The DACL from the descriptor (its pointer stays valid while `sa` lives).
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut windows_sys::Win32::Security::ACL = null_mut();
    if unsafe {
        GetSecurityDescriptorDacl(
            sa.attrs.lpSecurityDescriptor,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    } == 0
        || present == 0
    {
        return Err(last_error("GetSecurityDescriptorDacl"));
    }
    let status = unsafe {
        SetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if status != 0 {
        bail!(
            "cannot set the protected DACL on {} (Windows error {status})",
            path.display()
        );
    }
    Ok(())
}

/// Fails if `path` is a reparse point (symbolic link, junction, mount point) or cannot be read.
pub fn reject_reparse(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow!("cannot read {}: {e}", path.display()))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("{} is a link, which is not allowed here", path.display());
    }
    Ok(())
}

/// Whether the owner of `path` is `owner`. Checked by name, for folders.
pub fn path_owner_is(path: &Path, owner: &Sid) -> Result<bool> {
    let p = wide_path(path);
    let mut owner_ptr: *mut c_void = null_mut();
    let mut sd: *mut c_void = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_ptr,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    let _sd = LocalBox(sd);
    if status != 0 || owner_ptr.is_null() {
        bail!(
            "cannot read the owner of {} (Windows error {status})",
            path.display()
        );
    }
    Ok(unsafe { EqualSid(owner_ptr, owner.as_ptr()) } != 0)
}

/// A folder's owner (SID string) and its allowed entries (`(SID string, mask)`), or `None` for a NULL DACL.
pub type FolderSecurity = (String, Option<Vec<(String, u32)>>);

/// The owner (as a SID string) and the allowed access entries of the folder at `path`, as `(SID string,
/// access mask)`. `None` means a NULL DACL, which gives everyone full access. Deny and audit entries are
/// left out (a deny takes rights away); any other entry type is an error, since it may grant access in a
/// way this check does not read.
pub fn folder_security(path: &Path) -> Result<FolderSecurity> {
    /// `ACCESS_ALLOWED_ACE_TYPE` and the deny and audit types (winnt.h), as the header's `AceType` byte.
    const ACCESS_ALLOWED: u8 = 0;
    const ACCESS_DENIED: u8 = 1;
    const SYSTEM_AUDIT: u8 = 2;
    const SYSTEM_ALARM: u8 = 3;

    let p = wide_path(path);
    let mut owner_ptr: *mut c_void = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_ptr,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    // The owner and the DACL point into `sd`, so it lives until the end of this function.
    let _sd = LocalBox(sd);
    if status != 0 || owner_ptr.is_null() {
        bail!(
            "cannot read the security of {} (Windows error {status})",
            path.display()
        );
    }
    let owner = sid_to_string(owner_ptr)?;
    if dacl.is_null() {
        return Ok((owner, None));
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(last_error("GetAclInformation"));
    }
    let mut entries = Vec::with_capacity(info.AceCount as usize);
    for index in 0..info.AceCount {
        let mut ace: *mut c_void = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(last_error("GetAce"));
        }
        let kind = unsafe { (*(ace as *const ACE_HEADER)).AceType };
        match kind {
            ACCESS_ALLOWED => {
                let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
                // The SID follows the mask inside the ACE.
                let sid = unsafe {
                    (ace as *mut u8).add(std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart))
                };
                entries.push((sid_to_string(sid.cast())?, allowed.Mask));
            }
            ACCESS_DENIED | SYSTEM_AUDIT | SYSTEM_ALARM => {}
            other => bail!(
                "{} has an access entry of type {other} that this check cannot read",
                path.display()
            ),
        }
    }
    Ok((owner, Some(entries)))
}

/// Whether the owner of an open file is `owner`. Uses the handle, so the check is about the file that is
/// read, not a name that could be swapped.
pub fn file_owner_is(file: &File, owner: &Sid) -> Result<bool> {
    let mut owner_ptr: *mut c_void = null_mut();
    let mut sd: *mut c_void = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_ptr,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    let _sd = LocalBox(sd);
    if status != 0 || owner_ptr.is_null() {
        bail!("cannot read the owner of the file (Windows error {status})");
    }
    Ok(unsafe { EqualSid(owner_ptr, owner.as_ptr()) } != 0)
}

/// Opens `path` without following a link on its last component (for the owner and link checks).
pub fn open_no_follow(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Opens a file that only SYSTEM or the administrators can have written: a regular file, no link, owned by one
/// of them. The checks are made on the open handle.
pub fn open_trusted_file(path: &Path) -> Result<File> {
    let file = open_no_follow(path).map_err(|e| anyhow!("cannot open {}: {e}", path.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        bail!("{} is not a regular file", path.display());
    }
    for owner in ["S-1-5-18", "S-1-5-32-544"] {
        if file_owner_is(&file, &sid_from_string(owner)?)? {
            return Ok(file);
        }
    }
    bail!("{} belongs to another user", path.display())
}

/// Moves `from` over `to`, retrying while another process holds either file (a scan or an antivirus
/// handle). Gives up after about ten seconds.
pub fn move_replace(from: &Path, to: &Path) -> Result<()> {
    let (a, b) = (wide_path(from), wide_path(to));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let ok = unsafe {
            MoveFileExW(
                a.as_ptr(),
                b.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } != 0;
        if ok {
            return Ok(());
        }
        let code = last_error_code();
        let busy = code == ERROR_ACCESS_DENIED || code == ERROR_SHARING_VIOLATION;
        if !busy || Instant::now() >= deadline {
            bail!(
                "cannot move {} to {} (Windows error {code})",
                from.display(),
                to.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Deletes one file, retrying while it is busy. If it stays busy (a running executable is one), the
/// deletion is scheduled for the next restart and `Ok(true)` says so. A file that is not there is `Ok(false)`.
pub fn delete_file_or_schedule(path: &Path) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
            Err(_) => break,
        }
    }
    let p = wide_path(path);
    if unsafe { MoveFileExW(p.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
        return Err(last_error(&format!(
            "schedule removal of {}",
            path.display()
        )));
    }
    Ok(true)
}

/// Removes a folder tree, retrying while something in it is busy.
pub fn remove_tree_retry(path: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if Instant::now() >= deadline => bail!("cannot remove {}: {e}", path.display()),
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

/// The profile folder of the account with `sid`, from the ProfileList registry key (`ProfileImagePath`).
pub fn profile_dir(sid: &str) -> Result<PathBuf> {
    let key = wide(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let value = wide("ProfileImagePath");
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
    let mut bytes = 0u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            null_mut(),
            &mut bytes,
        )
    };
    if status != 0 || bytes < 2 {
        bail!("no profile folder is registered for the installing user (Windows error {status})");
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        bail!("cannot read the profile folder (Windows error {status})");
    }
    let len = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// Restricts DLL loading to the helper's own folder and System32, before any DLL (wintun.dll) is loaded.
pub fn harden_dll_search() {
    unsafe {
        SetDefaultDllDirectories(
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
    }
}

/// Owned service control manager or service handle.
pub struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn manager(access: u32) -> Result<ScHandle> {
    let h = unsafe { OpenSCManagerW(null(), null(), access) };
    if h.is_null() {
        return Err(last_error("OpenSCManagerW"));
    }
    Ok(ScHandle(h))
}

/// The service, or None when it is not installed.
pub fn open_service(name: &str, access: u32) -> Result<Option<ScHandle>> {
    let scm = manager(SC_MANAGER_CONNECT)?;
    let n = wide(name);
    let h = unsafe { OpenServiceW(scm.0, n.as_ptr(), access) };
    if h.is_null() {
        if last_error_code() == ERROR_SERVICE_DOES_NOT_EXIST {
            return Ok(None);
        }
        return Err(last_error("OpenServiceW"));
    }
    Ok(Some(ScHandle(h)))
}

fn query_process_status(h: &ScHandle) -> Result<SERVICE_STATUS_PROCESS> {
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let size = std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            h.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("QueryServiceStatusEx"));
    }
    Ok(status)
}

/// The process id of the running service, or an error when it is not installed or not running.
pub fn service_pid(name: &str) -> Result<u32> {
    let Some(h) = open_service(name, SERVICE_QUERY_STATUS)? else {
        bail!("the helper service is not installed");
    };
    let status = query_process_status(&h)?;
    if status.dwProcessId == 0 {
        bail!("the helper service is not running");
    }
    Ok(status.dwProcessId)
}

/// The command line an installed service runs, or None when it is not installed.
pub fn service_command_line(name: &str) -> Result<Option<String>> {
    let Some(h) = open_service(name, SERVICE_QUERY_CONFIG)? else {
        return Ok(None);
    };
    let mut needed = 0u32;
    // The first call only reports the size.
    unsafe {
        QueryServiceConfigW(h.0, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_error("QueryServiceConfigW"));
    }
    let mut buf = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    let config: *mut QUERY_SERVICE_CONFIGW = buf.as_mut_ptr().cast();
    if unsafe { QueryServiceConfigW(h.0, config, needed, &mut needed) } == 0 {
        return Err(last_error("QueryServiceConfigW"));
    }
    Ok(Some(unsafe { from_wide_ptr((*config).lpBinaryPathName) }))
}

pub fn service_installed(name: &str) -> Result<bool> {
    Ok(open_service(name, SERVICE_QUERY_STATUS)?.is_some())
}

/// Stops the service (if installed and not already stopped) and waits until it reports STOPPED.
pub fn stop_and_wait(name: &str, timeout: Duration) -> Result<()> {
    let Some(h) = open_service(name, SERVICE_STOP | SERVICE_QUERY_STATUS)? else {
        return Ok(());
    };
    let deadline = Instant::now() + timeout;
    loop {
        let state = query_process_status(&h)?.dwCurrentState;
        if state == SERVICE_STOPPED {
            return Ok(());
        }
        if state != SERVICE_STOP_PENDING {
            let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            if unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut status) } == 0
                && last_error_code() != ERROR_SERVICE_NOT_ACTIVE
            {
                return Err(last_error("ControlService(stop)"));
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "the helper service did not stop within {} seconds",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Creates the service (LocalSystem, automatic start, the given dependency) or, when it exists, sets the
/// same configuration on it.
pub fn create_or_configure(
    name: &str,
    display: &str,
    bin_path: &str,
    dependency: &str,
) -> Result<()> {
    let n = wide(name);
    let d = wide(display);
    let bin = wide(bin_path);
    // A REG_MULTI_SZ: the name, then an empty string.
    let mut deps = wide(dependency);
    deps.push(0);
    if let Some(h) = open_service(name, SERVICE_CHANGE_CONFIG)? {
        let account = wide("LocalSystem");
        let ok = unsafe {
            ChangeServiceConfigW(
                h.0,
                SERVICE_NO_CHANGE,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin.as_ptr(),
                null(),
                null_mut(),
                deps.as_ptr(),
                account.as_ptr(),
                null(),
                d.as_ptr(),
            )
        };
        if ok == 0 {
            return Err(last_error("ChangeServiceConfigW"));
        }
        return Ok(());
    }
    let scm = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let h = unsafe {
        CreateServiceW(
            scm.0,
            n.as_ptr(),
            d.as_ptr(),
            SERVICE_CHANGE_CONFIG,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin.as_ptr(),
            null(),
            null_mut(),
            deps.as_ptr(),
            null(),
            null(),
        )
    };
    if h.is_null() {
        return Err(last_error("CreateServiceW"));
    }
    unsafe {
        CloseServiceHandle(h);
    }
    Ok(())
}

/// Restart after each failure, with the delays in `restart_ms`, also for failures that are not crashes.
/// A restart action needs SERVICE_START on the handle too, or Windows answers "access denied".
pub fn set_failure_actions(name: &str, reset_secs: u32, restart_ms: &[u32]) -> Result<()> {
    let Some(h) = open_service(name, SERVICE_CHANGE_CONFIG | SERVICE_START)? else {
        bail!("the helper service is not installed");
    };
    let mut actions: Vec<SC_ACTION> = restart_ms
        .iter()
        .map(|&delay| SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: delay,
        })
        .collect();
    let info = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: reset_secs,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    if unsafe {
        ChangeServiceConfig2W(
            h.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&info as *const SERVICE_FAILURE_ACTIONSW).cast(),
        )
    } == 0
    {
        return Err(last_error("ChangeServiceConfig2W(failure actions)"));
    }
    let flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: 1,
    };
    if unsafe {
        ChangeServiceConfig2W(
            h.0,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast(),
        )
    } == 0
    {
        return Err(last_error("ChangeServiceConfig2W(failure flag)"));
    }
    Ok(())
}

pub fn set_sid_unrestricted(name: &str) -> Result<()> {
    let Some(h) = open_service(name, SERVICE_CHANGE_CONFIG)? else {
        bail!("the helper service is not installed");
    };
    let info = SERVICE_SID_INFO {
        dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
    };
    if unsafe {
        ChangeServiceConfig2W(
            h.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&info as *const SERVICE_SID_INFO).cast(),
        )
    } == 0
    {
        return Err(last_error("ChangeServiceConfig2W(service SID)"));
    }
    Ok(())
}

pub fn start_service(name: &str) -> Result<()> {
    let Some(h) = open_service(name, SERVICE_START)? else {
        bail!("the helper service is not installed");
    };
    if unsafe { StartServiceW(h.0, 0, null()) } == 0
        && last_error_code() != ERROR_SERVICE_ALREADY_RUNNING
    {
        return Err(last_error("StartServiceW"));
    }
    Ok(())
}

/// Marks the service for deletion. The caller stops it first.
pub fn delete_service(name: &str) -> Result<()> {
    let Some(h) = open_service(name, DELETE)? else {
        return Ok(());
    };
    if unsafe { DeleteService(h.0) } == 0 {
        return Err(last_error("DeleteService"));
    }
    Ok(())
}

/// A handle that waits on a process. It keeps the process object alive, so the process id cannot be
/// reused while it is held.
pub struct ProcessWatch(HANDLE);

// The handle is only waited on and closed, never shared mutably.
unsafe impl Send for ProcessWatch {}

impl ProcessWatch {
    pub fn open(pid: u32) -> Result<Self> {
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if h.is_null() {
            return Err(last_error(&format!("OpenProcess({pid})")));
        }
        Ok(Self(h))
    }

    pub fn exited(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }
}

impl Drop for ProcessWatch {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Runs `exe` with `args` through the "runas" verb (a UAC prompt) and waits for it. Returns its exit code, or
/// None when the prompt was declined.
pub fn run_elevated_wait(exe: &Path, args: &str) -> Result<Option<u32>> {
    let verb = wide("runas");
    let file = wide_path(exe);
    let params = wide(args);
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = 0; // SW_HIDE: no console window for the installer
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let code = last_error_code();
        if code == ERROR_CANCELLED {
            return Ok(None);
        }
        bail!("cannot start the installer with administrator rights (Windows error {code})");
    }
    if info.hProcess.is_null() {
        bail!("the installer did not start");
    }
    let process = Handle(info.hProcess);
    unsafe {
        WaitForSingleObject(process.raw(), u32::MAX);
    }
    let mut code = 0u32;
    if unsafe { GetExitCodeProcess(process.raw(), &mut code) } == 0 {
        return Err(last_error("GetExitCodeProcess"));
    }
    Ok(Some(code))
}
