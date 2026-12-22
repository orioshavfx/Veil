//! Privileged helper that runs the engine in TUN mode on behalf of one user.

#[cfg(unix)]
#[path = "../daemon_unix.rs"]
mod daemon;

#[cfg(unix)]
fn main() -> anyhow::Result<()> {
    daemon::main()
}

/// Windows: `--service --sid <SID>` runs under the service manager. The rest run elevated: `--install --sid <SID>`
/// started by the app with "runas", `--upgrade` and `--uninstall` by Veil's installer, `--rescue` by hand.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    use veil_helper::{
        UnsafeFolder, daemon_windows, install_elevated, rescue_elevated, uninstall_elevated, upgrade_elevated,
        windows_native, windows_plan,
    };

    // Before anything can load wintun.dll: only the helper's own folder and System32 are searched.
    windows_native::harden_dll_search();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--service", "--sid", sid] => daemon_windows::run_service(sid.to_string()),
        ["--install", "--sid", sid] => install_elevated(sid),
        ["--upgrade"] => upgrade_elevated(),
        ["--uninstall"] => uninstall_elevated(),
        ["--rescue"] => rescue_elevated(),
        _ => {
            eprintln!(
                "usage: veil-helper --service --sid <SID> | --install --sid <SID> | --upgrade | --uninstall | --rescue"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("veil-helper: {e:#}");
            if e.is::<UnsafeFolder>() {
                return ExitCode::from(windows_plan::EXIT_UNSAFE_FOLDER);
            }
            ExitCode::FAILURE
        }
    }
}
