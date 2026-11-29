//! Linux: systemd daemon, Unix socket, installation through pkexec (or directly as root).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::{LABEL, Request, Response, VERSION, is_current, status};

pub const SOCKET_PATH: &str = "/run/dev.veil.helper.sock";
pub const INSTALL_PATH: &str = "/usr/local/libexec/veil-helper";
pub const UNIT_PATH: &str = "/etc/systemd/system/dev.veil.helper.service";

/// Sends one request and waits for the response.
pub fn call(req: &Request) -> Result<Response> {
    let mut s = UnixStream::connect(SOCKET_PATH).context("helper is not running")?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    s.write_all(&line)?;
    let mut resp = String::new();
    BufReader::new(s).read_line(&mut resp)?;
    let resp: Response = serde_json::from_str(&resp)
        .context("bad response from the TUN helper (it may belong to another version of Veil; connect again to reinstall it)")?;
    if let Response::Error { message } = &resp {
        bail!("{}", crate::error_text(message));
    }
    Ok(resp)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn unit(uid: u32) -> String {
    format!(
        "[Unit]\n\
Description=Veil TUN helper\n\
After=network-online.target\n\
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

/// Installs (or upgrades) the systemd helper; asks for an administrator password via pkexec
/// unless already running as root.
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
    std::fs::copy(helper_binary, &staged_bin).context("cannot stage helper binary")?;
    std::fs::write(&staged_unit, unit(uid))?;
    let bin_hash = crate::file_hash(&staged_bin)?;
    let unit_hash = crate::file_hash(&staged_unit)?;
    let bin = shell_quote(&staged_bin.to_string_lossy());
    let unit_src = shell_quote(&staged_unit.to_string_lossy());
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
         systemctl daemon-reload && \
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

pub fn uninstall() -> Result<()> {
    let script = format!(
        "systemctl disable --now {LABEL}.service 2>/dev/null || true; \
         rm -f {UNIT_PATH} {INSTALL_PATH} {SOCKET_PATH}; \
         systemctl daemon-reload 2>/dev/null || true"
    );
    run_as_admin(&script)
}

fn run_as_admin(script: &str) -> Result<()> {
    let out = if unsafe { libc::geteuid() } == 0 {
        Command::new("/bin/sh").args(["-c", script]).output().context("cannot run /bin/sh")?
    } else {
        Command::new("pkexec")
            .args(["/bin/sh", "-c", script])
            .output()
            .context("cannot run pkexec (install polkit, or run `sudo veil helper-install`)")?
    };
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
    fn quotes_shell_paths() {
        assert_eq!(shell_quote("/tmp/a'b"), r"'/tmp/a'\''b'");
    }
}
