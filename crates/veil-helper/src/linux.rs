//! Linux: systemd daemon, Unix socket, installation through pkexec (or directly as root).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::killswitch;
use crate::{LABEL, Request, Response, VERSION, is_current, status};

pub const SOCKET_PATH: &str = "/run/dev.veil.helper.sock";
pub const INSTALL_PATH: &str = "/usr/local/libexec/veil-helper";
pub const UNIT_PATH: &str = "/etc/systemd/system/dev.veil.helper.service";
/// The unit file name of the oneshot that restores the block after reboot (see [`boot_unit`]).
pub const BOOT_UNIT_NAME: &str = "dev.veil.killswitch-boot.service";
pub const BOOT_UNIT_PATH: &str = "/etc/systemd/system/dev.veil.killswitch-boot.service";

/// Sends one request and waits for the response.
pub fn call(req: &Request) -> Result<Response> {
    let mut s = UnixStream::connect(SOCKET_PATH).context("helper is not running")?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    s.write_all(&line)?;
    let mut resp = String::new();
    BufReader::new(s).read_line(&mut resp)?;
    let resp: Response = serde_json::from_str(&resp).context(
        "bad response from the TUN helper (it may belong to another version of Veil; connect again to reinstall it)",
    )?;
    if let Response::Error { message } = &resp {
        bail!("{}", crate::error_text(message));
    }
    Ok(resp)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The helper's service. It starts after the boot block (which must be in place before any traffic
/// can leave), and after `network-pre.target`, as the network managers order themselves.
fn unit(uid: u32) -> String {
    format!(
        "[Unit]\n\
Description=Veil TUN helper\n\
After=network-pre.target {BOOT_UNIT_NAME}\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={INSTALL_PATH} --uid {uid}\n\
Restart=always\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

/// The unit that restores the block after reboot. It runs after the local filesystems and completes
/// before `network-pre.target`, which NetworkManager, networkd, ifupdown and ConnMan order themselves
/// after. It has no `ExecStop`, so shutdown never flushes the rules.
fn boot_unit() -> String {
    format!(
        "[Unit]\n\
Description=Veil kill switch: block after reboot\n\
DefaultDependencies=no\n\
Wants=network-pre.target\n\
Before=network-pre.target shutdown.target\n\
After=local-fs.target\n\
Conflicts=shutdown.target\n\
RequiresMountsFor={state_dir}\n\
ConditionPathExists={cache}\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart={INSTALL_PATH} --boot-block\n\
\n\
[Install]\n\
WantedBy=sysinit.target\n",
        state_dir = killswitch::STATE_DIR,
        cache = killswitch::persist_path(),
    )
}

/// Installs (or upgrades) the systemd helper and its boot block; asks for an administrator password via
/// pkexec unless already running as root.
pub fn install(helper_binary: &Path) -> Result<()> {
    if !helper_binary.exists() {
        bail!("helper binary not found at {}", helper_binary.display());
    }
    let uid = unsafe { libc::getuid() };
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let stage = std::env::temp_dir().join(format!("{LABEL}.install.{}.{}", std::process::id(), nanos));
    std::fs::DirBuilder::new().mode(0o700).create(&stage).context("cannot create stage directory")?;
    let staged_bin = stage.join("veil-helper");
    let staged_unit = stage.join(format!("{LABEL}.service"));
    let staged_boot = stage.join(BOOT_UNIT_NAME);
    std::fs::copy(helper_binary, &staged_bin).context("cannot stage helper binary")?;
    std::fs::write(&staged_unit, unit(uid))?;
    std::fs::write(&staged_boot, boot_unit())?;
    let bin_hash = crate::file_hash(&staged_bin)?;
    let unit_hash = crate::file_hash(&staged_unit)?;
    let boot_hash = crate::file_hash(&staged_boot)?;
    let bin = shell_quote(&staged_bin.to_string_lossy());
    let unit_src = shell_quote(&staged_unit.to_string_lossy());
    let boot_src = shell_quote(&staged_boot.to_string_lossy());
    // The boot unit is enabled, not started: starting it now would only re-run the boot block.
    let script = format!(
        "systemctl stop {LABEL}.service 2>/dev/null || true; \
         mkdir -p /usr/local/libexec && \
         cp -f {bin} {INSTALL_PATH} && \
         chown root:root {INSTALL_PATH} && \
         chmod 755 {INSTALL_PATH} && \
         [ \"$(sha256sum {INSTALL_PATH} | cut -d' ' -f1)\" = {bin_hash} ] && \
         cp -f {unit_src} {UNIT_PATH} && \
         chown root:root {UNIT_PATH} && \
         chmod 644 {UNIT_PATH} && \
         [ \"$(sha256sum {UNIT_PATH} | cut -d' ' -f1)\" = {unit_hash} ] && \
         cp -f {boot_src} {BOOT_UNIT_PATH} && \
         chown root:root {BOOT_UNIT_PATH} && \
         chmod 644 {BOOT_UNIT_PATH} && \
         [ \"$(sha256sum {BOOT_UNIT_PATH} | cut -d' ' -f1)\" = {boot_hash} ] && \
         systemctl daemon-reload && \
         systemctl enable {BOOT_UNIT_NAME} && \
         systemctl enable --now {LABEL}.service"
    );
    let result = run_as_admin(&script);
    let _ = std::fs::remove_dir_all(&stage);
    result?;
    for _ in 0..50 {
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

/// The uninstall script, in the order the kill switch needs (design section 8):
/// 1. stop the helper, so its watchdog cannot put the table back;
/// 2. remove the cache, so no block is restored at the next boot;
/// 3. remove the table with nft (the Off script, fed on stdin);
/// 4. disable both units;
/// 5. remove the units, the binary and the socket;
/// 6. reload systemd.
///
/// Any failure before step 5 stops the script, so the units (and the means to lift the table) stay.
pub fn uninstall_script() -> String {
    let [nft_main, nft_fallback] = killswitch::nft::NFT_PATHS;
    let off = shell_quote(killswitch::nft::OFF_SCRIPT);
    let cache = shell_quote(&killswitch::persist_path());
    format!(
        "systemctl stop {LABEL}.service 2>/dev/null || [ ! -e {UNIT_PATH} ] || exit 1; \
         rm -f {cache} || exit 1; \
         N={nft_main}; [ -x \"$N\" ] || N={nft_fallback}; \
         if [ -x \"$N\" ]; then printf '%s' {off} | \"$N\" -f - || exit 1; fi; \
         if [ -e {BOOT_UNIT_PATH} ]; then systemctl disable {BOOT_UNIT_NAME} || exit 1; fi; \
         if [ -e {UNIT_PATH} ]; then systemctl disable {LABEL}.service || exit 1; fi; \
         rm -f {UNIT_PATH} {BOOT_UNIT_PATH} {INSTALL_PATH} {SOCKET_PATH} || exit 1; \
         systemctl daemon-reload 2>/dev/null || true"
    )
}

pub fn uninstall() -> Result<()> {
    run_as_admin(&uninstall_script())
}

/// Installs a .deb over the installed one, as root (one password prompt). Root works on its own copy and
/// installs only the bytes given here, so that nothing can swap the file while the prompt is open. Dependencies
/// are not downloaded. False when the prompt was declined.
pub fn install_deb(package: &[u8]) -> Result<bool> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let stage = std::env::temp_dir().join(format!("{LABEL}.update.{}.{}", std::process::id(), nanos));
    std::fs::DirBuilder::new().mode(0o700).create(&stage).context("cannot create stage directory")?;
    let file = stage.join("veil.deb");
    let done = std::fs::write(&file, package)
        .context("cannot stage the package")
        .and_then(|()| crate::file_hash(&file))
        .and_then(|hash| admin_output(&install_deb_script(&file.to_string_lossy(), &hash)));
    let _ = std::fs::remove_dir_all(&stage);
    let out = done?;
    if out.status.success() {
        return Ok(true);
    }
    if matches!(out.status.code(), Some(126 | 127)) {
        return Ok(false);
    }
    bail!("the package was not installed: {}", String::from_utf8_lossy(&out.stderr).trim())
}

fn install_deb_script(file: &str, hash: &str) -> String {
    format!(
        "d=$(mktemp -d /var/tmp/veil-update.XXXXXX) || exit 1; trap 'rm -rf \"$d\"' EXIT; \
         cp -- {} \"$d/veil.deb\" || exit 1; \
         [ \"$(sha256sum \"$d/veil.deb\" | cut -d' ' -f1)\" = {hash} ] || {{ echo 'the package changed' >&2; exit 1; }}; \
         dpkg -i \"$d/veil.deb\" || exit 1",
        shell_quote(file)
    )
}

fn admin_output(script: &str) -> Result<std::process::Output> {
    if unsafe { libc::geteuid() } == 0 {
        Command::new("/bin/sh").args(["-c", script]).output().context("cannot run /bin/sh")
    } else {
        Command::new("pkexec")
            .args(["/bin/sh", "-c", script])
            .output()
            .context("cannot run pkexec (install polkit, or run `sudo veil helper-install`)")
    }
}

fn run_as_admin(script: &str) -> Result<()> {
    let out = admin_output(script)?;
    if !out.status.success() {
        if matches!(out.status.code(), Some(126 | 127)) {
            bail!("cancelled by user");
        }
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("installation failed: {}", err.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_systemd_unit() {
        let u = unit(1000);
        assert!(u.contains(&format!("ExecStart={INSTALL_PATH} --uid 1000")));
        assert!(u.contains("Restart=always"));
        assert!(u.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn helper_starts_after_the_boot_block_and_pre_network() {
        let u = unit(1000);
        assert!(u.contains("After=network-pre.target dev.veil.killswitch-boot.service\n"), "{u}");
        assert!(!u.contains("network-online"), "{u}");
    }

    #[test]
    fn boot_unit_has_the_designed_text() {
        let golden = "[Unit]\n\
Description=Veil kill switch: block after reboot\n\
DefaultDependencies=no\n\
Wants=network-pre.target\n\
Before=network-pre.target shutdown.target\n\
After=local-fs.target\n\
Conflicts=shutdown.target\n\
RequiresMountsFor=/var/lib/veil-helper\n\
ConditionPathExists=/var/lib/veil-helper/killswitch.json\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart=/usr/local/libexec/veil-helper --boot-block\n\
\n\
[Install]\n\
WantedBy=sysinit.target\n";
        assert_eq!(boot_unit(), golden);
    }

    #[test]
    fn boot_unit_orders_before_the_network_and_never_stops() {
        let u = boot_unit();
        for line in [
            "Wants=network-pre.target",
            "Before=network-pre.target shutdown.target",
            "After=local-fs.target",
            "ExecStart=/usr/local/libexec/veil-helper --boot-block",
            "ConditionPathExists=/var/lib/veil-helper/killswitch.json",
        ] {
            assert!(u.lines().any(|l| l == line), "missing {line}");
        }
        assert!(!u.contains("ExecStop"), "{u}");
    }

    #[test]
    fn uninstall_stops_the_helper_then_the_table_then_removes_units() {
        let s = uninstall_script();
        let stop = s.find(&format!("systemctl stop {LABEL}.service")).expect("stop");
        let cache = s.find("rm -f '/var/lib/veil-helper/killswitch.json'").expect("cache");
        let nft = s.find("-f -").expect("nft");
        let disable = s.find("systemctl disable").expect("disable");
        let rm_units = s.find(&format!("rm -f {UNIT_PATH}")).expect("rm units");
        assert!(stop < cache && cache < nft, "{s}");
        assert!(nft < disable && disable < rm_units, "{s}");
        // Both units go, and the table's Off script is what nft gets.
        assert!(s.contains(BOOT_UNIT_PATH));
        assert!(s.contains("'table inet veil\ndelete table inet veil\n'"));
        // Failure aborts: the steps before the removal all exit on error.
        assert!(s[..rm_units].matches("|| exit 1").count() >= 4, "{s}");
    }

    /// The .deb's own removal script does what `uninstall` does, and nothing on an upgrade.
    #[test]
    fn removing_the_package_removes_the_helper() {
        let prerm = include_str!("../../../app/src-tauri/linux/prerm.sh");
        let (head, body) = prerm.split_once("# The helper's own uninstall script:\n").expect("the marker");
        assert!(head.starts_with("#!/bin/sh\n") && head.contains("\n[ \"$1\" = remove ] || exit 0\n"));
        // Without a helper there is nothing to remove, and no reason to need nft.
        assert!(head.contains(&format!("[ -e {UNIT_PATH} ] || [ -e {BOOT_UNIT_PATH} ] || exit 0\n")));
        assert_eq!(body, format!("{}\n", uninstall_script()));
    }

    /// The script with a stand-in for dpkg: root installs exactly the bytes that were checked.
    #[test]
    fn a_package_is_installed_only_with_its_own_hash() {
        let dir = std::env::temp_dir().join(format!("veil-deb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, seen) = (dir.join("it's.deb"), dir.join("seen"));
        std::fs::write(&file, b"package").unwrap();
        let hash = crate::file_hash(&file).unwrap();
        let run = |hash: &str| {
            let fake = format!("dpkg() {{ cp \"$2\" {}; }}; ", shell_quote(&seen.to_string_lossy()));
            let script = fake + &install_deb_script(&file.to_string_lossy(), hash);
            Command::new("/bin/sh").args(["-c", &script]).output().unwrap()
        };
        let out = run(&hash);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(std::fs::read(&seen).unwrap(), b"package");
        std::fs::remove_file(&seen).unwrap();
        assert!(!run(&"0".repeat(64)).status.success());
        assert!(!seen.exists(), "a changed package never reaches dpkg");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn quotes_shell_paths() {
        assert_eq!(shell_quote("/tmp/a'b"), r"'/tmp/a'\''b'");
    }
}
