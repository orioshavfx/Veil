//! Windows helper plans that need no Windows API: names, the SDDL and binPath strings, and the order of
//! the install and uninstall steps. The executors in `windows.rs` run the steps in the order given here,
//! so the tests below cover the order the installer and uninstaller really follow.

/// The service name (the same label as the Unix daemons).
pub const SERVICE_NAME: &str = crate::LABEL;
pub const SERVICE_DISPLAY_NAME: &str = "Veil helper";
/// The service starts after the Base Filtering Engine, which holds the kill switch filters.
pub const SERVICE_DEPENDENCY: &str = "BFE";
/// The named pipe the requests come in on.
pub const PIPE_NAME: &str = r"\\.\pipe\dev.veil.helper";
pub const EXE_NAME: &str = "veil-helper.exe";
pub const DLL_NAME: &str = "wintun.dll";
/// Folder under %ProgramFiles% that holds the installed files.
pub const INSTALL_SUBDIR: &str = r"Veil\Helper";
/// Folder under %ProgramData% for the helper's own state (root only).
pub const STATE_SUBDIR: &str = r"Veil\helper";
/// Downloads from GitHub land here; authenticated users may read them.
pub const UPDATE_SUBDIR: &str = "update";
pub const GEO_SUBDIR: &str = "geo";

/// Protected DACL: SYSTEM and Administrators only, inherited by everything below.
pub const STATE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// The update folder: the same, plus read and execute for authenticated users (the app reads the file).
pub const UPDATE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;AU)";

/// Failure actions: restart after 1 s, 1 s, then 5 s; the failure count resets after a day.
pub const FAILURE_RESTART_MS: [u32; 3] = [1000, 1000, 5000];
pub const FAILURE_RESET_SECS: u32 = 86400;

/// Whether `sid` is a well-formed Windows SID string (`S-1-` followed by numeric parts). The SID is
/// put into SDDL and the service command line, so nothing else may get through.
pub fn valid_sid(sid: &str) -> bool {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return false;
    }
    let mut count = 0;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 1
}

/// Strips the `\\?\` prefix that `Path::canonicalize` adds on Windows.
pub fn strip_verbatim(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

/// Whether `child` is `parent` or a path inside it. Windows names are compared without case, and a
/// sibling that only shares a prefix (`C:\Users\ab` against `C:\Users\a`) is not inside.
pub fn path_is_within(child: &str, parent: &str) -> bool {
    let c = child.to_lowercase();
    let p = parent.trim_end_matches(['\\', '/']).to_lowercase();
    c == p || c.starts_with(&format!("{p}\\"))
}

// Access rights (winnt.h), as they appear in an ACE mask.
pub const FILE_ADD_FILE: u32 = 0x0000_0002;
pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
pub const FILE_ADD_SUBDIRECTORY: u32 = 0x0000_0004;
pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
pub const FILE_WRITE_EA: u32 = 0x0000_0010;
pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
pub const DELETE: u32 = 0x0001_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;

/// Every right that lets a principal change a folder or the files in it.
pub const WRITE_RIGHTS: u32 = FILE_ADD_FILE
    | FILE_WRITE_DATA
    | FILE_ADD_SUBDIRECTORY
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// Groups that stand for ordinary users: none of them may hold a write right on the helper's folder.
const BROAD_SIDS: [(&str, &str); 5] = [
    ("S-1-1-0", "Everyone"),
    ("S-1-5-11", "Authenticated Users"),
    ("S-1-5-32-545", "Users"),
    ("S-1-5-4", "Interactive"),
    ("S-1-5-7", "Anonymous Logon"),
];

/// The only accounts that may own the helper's folder: SYSTEM, Administrators, TrustedInstaller.
const TRUSTED_OWNER_SIDS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// Decides whether the folder the helper installs from is safe to install from, given its owner and its
/// allowed access entries (`(sid string, access mask)`, from the DACL). `dacl` is `None` for a NULL DACL,
/// which gives everyone full access. Returns the reason for a refusal, which names the offending entry.
/// Only allow entries are passed in: a deny entry takes rights away, so leaving it out is the safe side.
pub fn source_folder_refusal(owner: &str, dacl: Option<&[(&str, u32)]>) -> Result<(), String> {
    if !TRUSTED_OWNER_SIDS.contains(&owner) {
        return Err(format!(
            "the folder is owned by {owner}, not by SYSTEM, Administrators or TrustedInstaller"
        ));
    }
    let Some(entries) = dacl else {
        return Err(
            "the folder has no access list (a NULL DACL), so everyone can write to it".into(),
        );
    };
    for &(sid, mask) in entries {
        if mask & WRITE_RIGHTS == 0 {
            continue;
        }
        if let Some((_, name)) = BROAD_SIDS.iter().find(|(broad, _)| *broad == sid) {
            return Err(format!("{name} ({sid}) can write to the folder"));
        }
    }
    Ok(())
}

/// The pipe's security descriptor: SYSTEM has full access, the installing user may read and write.
pub fn pipe_sddl(user_sid: &str) -> Result<String, String> {
    if !valid_sid(user_sid) {
        return Err(format!("not a SID: {user_sid}"));
    }
    Ok(format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{user_sid})"))
}

/// The service's command line: the executable in quotes, then the arguments. A quote in the path cannot
/// be written safely, so it is refused.
pub fn service_bin_path(exe: &str, user_sid: &str) -> Result<String, String> {
    if exe.contains('"') {
        return Err(format!("the helper path contains a quote: {exe}"));
    }
    if !valid_sid(user_sid) {
        return Err(format!("not a SID: {user_sid}"));
    }
    Ok(format!("\"{exe}\" --service --sid {user_sid}"))
}

/// The user's SID in the command line of an installed service (see [`service_bin_path`]).
pub fn sid_in_bin_path(bin_path: &str) -> Option<&str> {
    let args = bin_path.rsplit('"').next()?;
    let sid = args.trim().strip_prefix("--service --sid ")?.trim();
    valid_sid(sid).then_some(sid)
}

/// Exit code of `--install` when the folder it runs from is not safe to install from (see
/// [`source_folder_refusal`]). Any other failure is 1.
pub const EXIT_UNSAFE_FOLDER: u8 = 3;

/// What the app says for a failed `--install`.
pub fn install_failure(code: u32, folder: &str) -> String {
    if code == u32::from(EXIT_UNSAFE_FOLDER) {
        format!(
            "Veil's helper cannot be installed from {folder}: any program of yours can change files there, and the helper \
             runs with administrator rights. Install Veil with its installer (it goes to Program Files), or use Proxy mode."
        )
    } else {
        format!("the Veil helper installer failed (exit code {code})")
    }
}

/// One step of an install, in the order it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStep {
    /// Stop a running service and wait until it is STOPPED, so its files can be replaced.
    StopExisting,
    /// Create the install folder and the protected state folders.
    PrepareDirs,
    /// Copy the executable and wintun.dll through temporary files, then move them into place.
    WriteFiles,
    /// Create the service, or change its configuration when it exists.
    ConfigureService,
    /// Restart after failure (also on non-crash failures).
    FailureActions,
    /// SERVICE_SID_TYPE_UNRESTRICTED.
    ServiceSidType,
    /// Start the service. Always last.
    StartService,
}

pub fn install_steps() -> [InstallStep; 7] {
    [
        InstallStep::StopExisting,
        InstallStep::PrepareDirs,
        InstallStep::WriteFiles,
        InstallStep::ConfigureService,
        InstallStep::FailureActions,
        InstallStep::ServiceSidType,
        InstallStep::StartService,
    ]
}

/// One step of an uninstall, in the order it runs. Any failure before `DeleteService` aborts the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallStep {
    /// Stop the service and wait for STOPPED, so nothing runs while the files go and nothing puts the
    /// filters back.
    StopService,
    /// Remove the kill switch: the cache of "block after reboot", then every filter. If this fails, the
    /// service stays (and is started again), because it is what can still lift the block.
    LiftBlock,
    DeleteService,
    /// The executable and wintun.dll, then the install folder if empty.
    RemoveFiles,
    /// The state folder (DNS backup, geo copy, downloads, log). Last.
    RemoveStateDirs,
}

pub fn uninstall_steps() -> [UninstallStep; 5] {
    [
        UninstallStep::StopService,
        UninstallStep::LiftBlock,
        UninstallStep::DeleteService,
        UninstallStep::RemoveFiles,
        UninstallStep::RemoveStateDirs,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    #[test]
    fn pipe_sddl_grants_system_and_the_installing_user_only() {
        assert_eq!(
            pipe_sddl(SID).unwrap(),
            format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{SID})")
        );
    }

    #[test]
    fn sddl_refuses_a_sid_that_could_change_the_descriptor() {
        assert!(pipe_sddl("S-1-5-21-1)(A;;GA;;;WD").is_err());
        assert!(pipe_sddl("S-1-5-21-1 ").is_err());
        assert!(pipe_sddl("").is_err());
        assert!(pipe_sddl("S-1-").is_err());
        assert!(pipe_sddl("S-1-5-x").is_err());
        assert!(pipe_sddl("S-1-5-21--1001").is_err());
        assert!(pipe_sddl("X-1-5-21-1001").is_err());
    }

    #[test]
    fn valid_sid_accepts_the_usual_forms() {
        assert!(valid_sid("S-1-5-18"));
        assert!(valid_sid(SID));
        assert!(valid_sid(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        ));
    }

    #[test]
    fn service_bin_path_quotes_the_executable_and_passes_the_sid() {
        let exe = r"C:\Program Files\Veil\Helper\veil-helper.exe";
        assert_eq!(
            service_bin_path(exe, SID).unwrap(),
            format!("\"{exe}\" --service --sid {SID}")
        );
        // A path with spaces is the normal case: the quotes are what keeps it one argument.
        assert!(
            service_bin_path(exe, SID)
                .unwrap()
                .starts_with("\"C:\\Program Files\\")
        );
    }

    #[test]
    fn service_bin_path_refuses_a_quote_or_a_bad_sid() {
        assert!(service_bin_path(r#"C:\a"b\veil-helper.exe"#, SID).is_err());
        assert!(service_bin_path(r"C:\x\veil-helper.exe", "S-1-5-18 --service").is_err());
    }

    #[test]
    fn the_sid_of_an_installed_service_is_read_back() {
        let bin = service_bin_path(r"C:\Program Files\Veil\Helper\veil-helper.exe", SID).unwrap();
        assert_eq!(sid_in_bin_path(&bin), Some(SID));
        for bad in ["", "\"C:\\x.exe\"", "\"C:\\x.exe\" --service --sid S-1-5-x", "\"C:\\x.exe\" --install --sid S-1-5-18"] {
            assert_eq!(sid_in_bin_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_refused_folder_is_explained() {
        let text = install_failure(u32::from(EXIT_UNSAFE_FOLDER), r"C:\Users\a\Veil");
        assert!(text.contains(r"C:\Users\a\Veil") && text.contains("installer"), "{text}");
        assert!(install_failure(1, "x").contains("exit code 1"));
    }

    #[test]
    fn geo_folder_must_be_inside_the_profile() {
        let profile = r"C:\Users\Alice";
        assert!(path_is_within(r"C:\Users\Alice\AppData\geo", profile));
        assert!(
            path_is_within(r"c:\users\alice\geo", profile),
            "case does not matter"
        );
        assert!(path_is_within(profile, profile), "the profile itself");
        assert!(
            path_is_within(r"C:\Users\Alice\", profile),
            "a trailing separator on the child"
        );
        assert!(
            !path_is_within(r"C:\Users\Alicia\geo", profile),
            "a sibling sharing the prefix"
        );
        assert!(!path_is_within(r"C:\Users\Bob\geo", profile));
        assert!(!path_is_within(r"C:\Windows\System32", profile));
        assert!(
            !path_is_within(r"C:\Users", profile),
            "a parent of the profile"
        );
        assert!(
            path_is_within(r"C:\Users\Alice", r"C:\Users\Alice\"),
            "a trailing separator on the parent"
        );
    }

    #[test]
    fn verbatim_prefix_is_removed_once() {
        assert_eq!(strip_verbatim(r"\\?\C:\Users\a"), r"C:\Users\a");
        assert_eq!(strip_verbatim(r"C:\Users\a"), r"C:\Users\a");
    }

    #[test]
    fn service_name_and_pipe_are_the_agreed_ones() {
        assert_eq!(SERVICE_NAME, "dev.veil.helper");
        assert_eq!(PIPE_NAME, r"\\.\pipe\dev.veil.helper");
        assert_eq!(SERVICE_DEPENDENCY, "BFE");
        assert_eq!(FAILURE_RESTART_MS, [1000, 1000, 5000]);
    }

    #[test]
    fn install_runs_stop_before_files_and_start_last() {
        let steps = install_steps();
        let at = |s: InstallStep| steps.iter().position(|x| *x == s).expect("step present");
        assert_eq!(steps[0], InstallStep::StopExisting);
        assert_eq!(steps[steps.len() - 1], InstallStep::StartService);
        // The running executable must be stopped before it is replaced.
        assert!(at(InstallStep::StopExisting) < at(InstallStep::WriteFiles));
        // The folders exist before the files go into them.
        assert!(at(InstallStep::PrepareDirs) < at(InstallStep::WriteFiles));
        // The service refers to files that are already in place, and its failure and SID settings
        // follow its creation (ChangeServiceConfig2 needs the service).
        assert!(at(InstallStep::WriteFiles) < at(InstallStep::ConfigureService));
        assert!(at(InstallStep::ConfigureService) < at(InstallStep::FailureActions));
        assert!(at(InstallStep::ConfigureService) < at(InstallStep::ServiceSidType));
        assert!(at(InstallStep::ServiceSidType) < at(InstallStep::StartService));
        assert!(at(InstallStep::FailureActions) < at(InstallStep::StartService));
    }

    #[test]
    fn uninstall_stops_first_then_deletes_the_service_then_the_files() {
        let steps = uninstall_steps();
        let at = |s: UninstallStep| steps.iter().position(|x| *x == s).expect("step present");
        assert_eq!(steps[0], UninstallStep::StopService);
        // The block goes while the service cannot restore it, and before the service itself.
        assert!(at(UninstallStep::StopService) < at(UninstallStep::LiftBlock));
        assert!(at(UninstallStep::LiftBlock) < at(UninstallStep::DeleteService));
        // Files only after the service is gone.
        assert!(at(UninstallStep::DeleteService) < at(UninstallStep::RemoveFiles));
        assert!(at(UninstallStep::RemoveFiles) < at(UninstallStep::RemoveStateDirs));
        assert_eq!(steps[steps.len() - 1], UninstallStep::RemoveStateDirs);
    }

    const ADMINS: &str = "S-1-5-32-544";
    const SYSTEM: &str = "S-1-5-18";
    const USERS: &str = "S-1-5-32-545";
    const AUTHENTICATED: &str = "S-1-5-11";
    /// FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | FILE_EXECUTE | READ_CONTROL | SYNCHRONIZE
    const READ_EXECUTE: u32 = 0x0012_00A9;
    const FULL: u32 = 0x001F_01FF;

    #[test]
    fn source_folder_refuses_users_with_write() {
        let dacl = [(ADMINS, FULL), (USERS, READ_EXECUTE | FILE_ADD_FILE)];
        let err = source_folder_refusal(ADMINS, Some(&dacl)).unwrap_err();
        assert!(err.contains("Users (S-1-5-32-545)"), "{err}");
    }

    #[test]
    fn source_folder_refuses_authenticated_users_with_write() {
        let dacl = [
            (ADMINS, FULL),
            (AUTHENTICATED, READ_EXECUTE | GENERIC_WRITE),
        ];
        let err = source_folder_refusal(SYSTEM, Some(&dacl)).unwrap_err();
        assert!(err.contains("Authenticated Users"), "{err}");
    }

    #[test]
    fn source_folder_refuses_every_write_right_for_a_broad_group() {
        let rights = [
            FILE_ADD_FILE,
            FILE_WRITE_DATA,
            FILE_ADD_SUBDIRECTORY,
            FILE_APPEND_DATA,
            FILE_WRITE_EA,
            FILE_WRITE_ATTRIBUTES,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_WRITE,
            GENERIC_ALL,
        ];
        for right in rights {
            let dacl = [(ADMINS, FULL), (USERS, right)];
            assert!(
                source_folder_refusal(ADMINS, Some(&dacl)).is_err(),
                "right {right:#x} must be refused"
            );
        }
    }

    #[test]
    fn source_folder_refuses_write_for_each_broad_group() {
        for sid in ["S-1-1-0", AUTHENTICATED, USERS, "S-1-5-4", "S-1-5-7"] {
            let dacl = [(ADMINS, FULL), (sid, FILE_WRITE_DATA)];
            assert!(
                source_folder_refusal(ADMINS, Some(&dacl)).is_err(),
                "{sid} with write must be refused"
            );
        }
    }

    #[test]
    fn source_folder_accepts_administrators_only() {
        let dacl = [(SYSTEM, FULL), (ADMINS, FULL)];
        assert_eq!(source_folder_refusal(SYSTEM, Some(&dacl)), Ok(()));
        assert_eq!(source_folder_refusal(ADMINS, Some(&dacl)), Ok(()));
    }

    #[test]
    fn source_folder_accepts_users_with_read_only() {
        let dacl = [
            (ADMINS, FULL),
            (USERS, READ_EXECUTE),
            (AUTHENTICATED, READ_EXECUTE),
        ];
        assert_eq!(source_folder_refusal(ADMINS, Some(&dacl)), Ok(()));
    }

    #[test]
    fn source_folder_refuses_a_user_owner_even_with_a_safe_dacl() {
        let dacl = [(ADMINS, FULL), (USERS, READ_EXECUTE)];
        let err = source_folder_refusal(USERS, Some(&dacl)).unwrap_err();
        assert!(err.contains("owned by S-1-5-32-545"), "{err}");
    }

    #[test]
    fn source_folder_accepts_trustedinstaller_as_owner() {
        let ti = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        let dacl = [(ti, FULL)];
        assert_eq!(source_folder_refusal(ti, Some(&dacl)), Ok(()));
    }

    #[test]
    fn source_folder_refuses_an_unknown_owner() {
        let dacl = [(ADMINS, FULL)];
        assert!(source_folder_refusal("S-1-5-21-1111-2222-3333-1001", Some(&dacl)).is_err());
    }

    #[test]
    fn source_folder_refuses_a_null_dacl() {
        assert!(source_folder_refusal(ADMINS, None).is_err());
    }
}
