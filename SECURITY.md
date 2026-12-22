# Security

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private reporting: the **Security** tab →
**Report a vulnerability**. Include the Veil version, the system and its version, and steps to reproduce.
This is a small hobby-scale project: there is no bug bounty and no guaranteed response time.

Supported: the latest release only (1.0.0-beta.x, macOS on Apple Silicon). The Windows build is experimental.

## Known limitations

Veil 1.0.0-beta.3 has had a code review of the root helper but **no independent security audit**.
These are the weaknesses we know about. They are not fixed yet.

### The TUN helper runs as root

TUN mode installs `dev.veil.helper`, a launchd daemon that runs as root and keeps running
(`RunAtLoad`, `KeepAlive`) until you remove it (see the README).

1. **It trusts every process of the user who installed it.** Access is checked by uid only
   (`getpeereid` on `/var/run/dev.veil.helper.sock`), not by code signature. Any program that runs
   as that user can tell the helper to start a tunnel to a server of its choice. It can then route
   all traffic of the machine, including other users and root, through that server, change the
   system DNS, and add or remove host routes. It cannot run arbitrary code as root through this.
   Do not install the helper on a machine where untrusted code runs under your account, and do not
   let a user without administrator rights install it.
2. **Install and update are not signature-checked.** The app installs the `veil-helper` binary from
   its own bundle with `osascript … with administrator privileges`, and asks for the password again
   whenever that file changes. If `/Applications/Veil.app` is writable by malware running as you,
   it could replace the helper and get root after you type the password. Do not enter the password
   if you have not just installed or updated Veil. Builds are not notarized.
3. **The helper log may be readable by other local users.** `/var/log/dev.veil.helper.log` is written
   by launchd. It contains your server address and the destinations of failed connections, and it is
   not rotated. Check the permissions with `ls -l /var/log/dev.veil.helper.log`.
4. **If the helper is killed, DNS stays at `198.18.0.2`** until launchd restarts it (it normally does
   within seconds and restores DNS). If it does not, run
   `networksetup -setdnsservers <service> Empty`.
5. **`veil-cli run --tun` with `sudo`** (debug CLI) makes root read and write files in your user data
   directory. Do not use it on multi-user machines. Use the app instead.
6. **The kill switch is a convenience against accidental leaks, not a firewall.** It is pf rules in
   the anchor `dev.veil`, held by the helper. It has three states:
   - **Session:** the tunnel is running. Traffic goes through the tunnel; only the helper's own
     traffic (`user 0`) goes direct.
   - **Held:** after Quit or tunnel loss, with no tunnel. Only the helper's DNS (port 53) and, if
     **Direct updates** is on, the GitHub download hosts pass, so hostnames can resolve.
   - **Boot:** only if **Block after reboot** is on. From boot until Veil starts, the block uses a
     cache of server IPs and no DNS.

   Loopback, DHCP, the local network (10/8, 172.16/12, 192.168/16, 169.254/16, link-local and
   multicast IPv4/IPv6) and AirDrop (`awdl0`) pass in every state, and so do the configured server
   endpoints. **Keep block on quit** keeps the block after Quit; without it, Quit lifts the block.
   If the cache is missing or unreadable at boot, the whole network is blocked (except the local
   network and DHCP) until Veil starts, and Veil itself is blocked too. Rescue:
   `sudo pfctl -a dev.veil -F all`.
7. **Local proxy port without authentication.** In Proxy mode and in the helper, the local
   SOCKS/HTTP port listens on `127.0.0.1` and any local user can use it.

### The kill switch (pf)

- **Root processes can reach the network directly** while a session runs (pf `user 0`). A root
  process other than Veil's helper can leave the machine.
- **Stop over the helper socket has no caller signature check** without a Developer ID (see item 1).
- **Boot block window:** at start there is a short window before the kill switch applies at the
  helper level and before the cache loads.
- **Boot IP refresh is not implemented:** the cached server IPs are not refreshed in the background yet.
- **pf behaviour is not yet verified on macOS in every case.**

### The kill switch on Linux and Windows

The states and what passes in each are those of macOS (item 6). What differs:

- **Linux (nftables):** one table, `inet veil`. While a session runs, root processes can leave directly, as with
  pf. Another program that flushes the whole ruleset (`nft flush ruleset`, a restart of `nftables.service`) opens
  the network until the helper's check restores the table, at most 5 seconds. "Block after reboot" is a systemd
  unit that runs before the network is set up; networking inside the initramfs is not covered. Rescue: see the
  README. Checked in network namespaces with the real helper (`app/linux-kit/killswitch-netns-test.py`), IPv4 only.
- **Windows (Windows Filtering Platform):** filters in Veil's own sublayer of the highest weight. Only the
  installed helper, run by its own service, may leave directly: Windows' own services are blocked like any other
  program. While a tunnel runs, DNS outside it is blocked, the router's included. "Block after reboot" is a
  persistent copy that Windows restores before any program runs, plus a boot-time copy for the moments before that.
  - An administrator can remove the filters. The helper checks every 5 seconds and puts them back.
  - Traffic that the machine forwards (WSL2, Hyper-V behind NAT, the mobile hotspot) is filtered too. Virtual
    machines **bridged** to the network adapter do not pass Windows' network stack and are not blocked.
  - Windows' "fast startup" keeps the filters as they were at "Shut down". Ending the session with "Block after
    reboot" on therefore leaves the block in place. If Veil was quit before (block lifted), "Shut down" and power on
    leave it lifted; "Restart" always blocks.
  - None of this has been tested on a user's Windows yet.
- **Names while held (all systems):** the local network is always open, so a program can still ask a DNS server on
  the router for names while the block is held or before Veil starts. The connections are blocked; the names are not.
- **100.64.0.0/10** (Tailscale and carrier NAT) is not part of the local network: the kill switch blocks it.

### The Windows helper service

- It runs as LocalSystem and answers only the user who installed it (and SYSTEM) on a named pipe, at medium
  integrity or above. Like the socket on macOS and Linux, it does not check which program is asking (item 1).
- Its files are copied from Veil's folder with one administrator prompt. The installer refuses a folder whose owner
  or access list lets ordinary users change files there, so it accepts `C:\Program Files\Veil` and not a portable copy.
- The packages have no Windows (Authenticode) signature: SmartScreen warns, and the prompt shows an unknown
  publisher. Compare `SHA256SUMS-windows` first.

### Your data

- `~/Library/Application Support/dev.veil.veil/state.json` holds your links, UUIDs, passwords and
  subscription URLs. It relies on file permissions (see the hardening notes in `CHANGELOG.md`).
- Check `~/Library/Logs/Veil/veil.log` before attaching it to an issue and remove addresses,
  UUIDs, passwords and subscription URLs.

### Builds

Release builds are ad-hoc signed and **not notarized**. Check `SHA256SUMS` from the release or
build from source.

### In-app updates

Written for macOS; Windows and Linux follow the same rules with their own package (the installer, the `.deb`, the
AppImage), each signed for its version and listed in the same `latest.json`. On Windows the installer asks for
administrator permission and ends Veil itself. A `.deb` is installed by root from root's own copy, after a check that
it is the file whose signature was verified; missing dependencies are not downloaded. An AppImage is replaced with
the user's own rights. The portable Windows zip and builds from source make no update requests.

- **Where from:** only `https://github.com/orioshavfx/Veil/releases/latest/download/latest.json`
  (HTTPS, compiled into the app), and the `Veil.app.tar.gz` it names. GitHub's "latest release"
  is the trust root for *which* version is offered; the signature decides *whether* it is installed.
  **Direct updates** (Settings, off by default) lets the TUN helper, as root, fetch the package
  itself from `github.com`, `release-assets.githubusercontent.com` and
  `objects.githubusercontent.com` only, over TCP 443 to the resolved IPs of those hosts. The app
  still verifies the signature. The update check still goes through the VPN in this version;
  `latest.json` is not yet fetched directly.
- **Release channel:** only signed releases, only from github.com, no telemetry, and nothing is
  downloaded automatically during install.
- **Signature:** every update package is signed with minisign (Tauri's updater format) by a key
  that only the project owner has (on their own Mac and as a GitHub Actions secret; never in the
  repository). The public key is compiled into the app (`UPDATER_PUBKEY` in
  `app/src-tauri/src/updater.rs`). A package whose signature does not verify is not installed.
  The signature also covers the version it was made for, and the app requires it to match the
  announced version, so an older signed release cannot be passed off as a newer one; and only a
  version greater than the running one is installed (no downgrades). The release workflow
  checks the same before it publishes anything: it fails when `UPDATER_PUBKEY` is empty or when
  the signature does not verify with it for the tagged version (`app/tools/update-sig-check`,
  which checks the way the updater plugin does). The private key and its password are given only
  to the signing step, never to the build.
- **Builds without a key** (an empty `UPDATER_PUBKEY`, as in source builds) make no update
  requests at all and say "Updates are not configured in this build".
- **What it cannot protect against:** someone with the signing key or with write access to the
  repository's releases and secrets can ship an update. The app bundle itself is not notarized;
  the update keeps the same ad-hoc signature model.
- **Order of steps:** download and signature check first (the VPN keeps running), then the VPN is
  stopped exactly as on Quit (system proxy, DNS and routes restored, a standby included), then the
  bundle is replaced (macOS asks for an administrator password if the folder is not writable) and
  the app restarts. An update is not started while Veil is connecting, and only one at a time.
  Before the download, Veil checks that it runs from an app bundle that can be replaced (not App
  Translocation, not a read-only disk); otherwise it stops with an error and the VPN is not
  touched. If the installation fails after the VPN was stopped, the VPN stays off (kill switch
  included) and the app says so until you connect again.
- **The TUN helper after an update:** the new app ships a new `veil-helper`. Before the next TUN
  connection the app compares the running helper with the one in its bundle (SHA-256) and
  reinstalls it if they differ, which asks for the administrator password (see item 2 above:
  enter it only right after you installed or updated Veil). A helper of another version that
  gets a request it does not understand answers only `bad request: unknown variant …`; the new
  app turns that answer into a message that says to disconnect and connect again, which
  reinstalls the helper (`error_text` in `crates/veil-helper`).
- **Homebrew:** the cask downloads `Veil.zip` from the same GitHub release and checks its SHA-256.
  It is marked `auto_updates`, so Homebrew leaves updates to the app.
- **Network:** the update check is the only request Veil makes on its own (once at startup, if
  enabled, and when you click "Check for updates"); the download follows "Install and restart".
  Both go to github.com (downloads may be redirected to `*.githubusercontent.com`). GitHub sees
  your IP address (the real one if the VPN is not connected at that moment) and the User-Agent
  `tauri-plugin-updater/<version>`; the app version is not sent. The startup check can be turned
  off in Settings → Updates.

### Network requests and data files (Unreleased)

Veil contains no built-in server, subscription or geo-list addresses and makes no network
requests of its own beyond your servers, their pings, the subscription URLs you add and the
update check described above. Geo
lists are no longer bundled or downloaded: `geoip.dat` / `geosite.dat` are read only if you
put them into the data folder yourself, so their source and integrity are up to you. With the
TUN helper they are copied into a root-owned folder with the checks described in the code
(`crates/veil-helper`).

### Not covered

Veil is a proxy client. It does not make you anonymous, and it cannot protect you from a server
you do not trust.

## Planned hardening

- Install the helper with `SMAppService` and verify the client's code signature (audit token)
  in the helper instead of trusting the uid.
- Verify the helper's signature before installing it, and install it through a temporary file
  and an atomic move.
- Restrict the server address and host routes the helper accepts to public addresses.
- Make the helper log private, rotated and free of destination addresses.
