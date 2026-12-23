# Changelog

## Unreleased

Linux and Windows catch up with the macOS release. Neither was tested on a user's machine yet: this goes out as
a prerelease first.

### Fixed

- TUN mode, all systems: the part that turns packets into connections has a new TCP implementation. Before,
  a program was not told that a site had closed the connection and waited for good, closed connections were never
  freed, a lost packet could stop a connection for good (with many downloads at once a third of them hung), and
  an upload to a slow site was kept in memory whole.
- Linux without systemd-resolved: when the system rewrote `/etc/resolv.conf` during a session (a new network),
  names were asked past the tunnel, and disconnecting put the DNS server of the old network back.
- Linux: with very many downloads at once a site could take 5 seconds to open: questions to the resolver were
  pushed out of the tunnel's queue. The queue is longer.
- Linux: a helper that crashed left the route to the VPN server behind.
- Windows: TUN mode could take all memory and CPU: multicast and broadcast went around in a loop through the
  tunnel. They are no longer relayed.
- Windows: "Block after reboot" ended when Windows' filtering service started and came back only with the helper,
  some seconds later: Windows ignores filters of a provider that names no service. It is named now, and the
  filters of earlier test builds are replaced when the helper starts.
- Windows: TUN mode did not start when the Administrators group owned the data folder.
- A TUN start that failed on the data folder returned before the kill switch was engaged.

### Added

- Linux and Windows: Tailscale works during a session with the kill switch, without a setting. Only traffic
  between Tailscale addresses on Tailscale's adapter passes, and on Windows its service. Its DNS server stays
  closed, so machines are reached by address, not by name. Sites behind an exit node, and Tailscale while the
  block is held, stay closed.
- Windows: the kill switch, with the same states as on macOS (session, held, boot), "Keep the block when Veil
  quits" and "Block after reboot". It uses the Windows Filtering Platform. "Block after reboot" holds from the
  start of Windows, before any program runs.
- Windows: an installer (`Veil-windows-x64-setup.exe`). TUN mode needs it: the helper service refuses to be
  installed from a folder that ordinary programs can write to, which the portable zip always is.
- Windows and Linux: in-app updates, signed and checked as on macOS, for the Windows installer, the `.deb` and
  the AppImage. The portable zip still points to the releases page.
- Windows and Linux: "Download updates directly from GitHub".
- Windows: `veil-rescue.ps1` and `veil-helper.exe --rescue` lift the kill switch whatever state it is in.
- Linux: starting Veil again shows the window of the running one instead of a second tray icon.

### Changed

- Windows: in TUN mode names are asked through the tunnel only. Windows also asked the resolver of the physical
  adapter before, so the router saw every name and domain rules could miss.
- Windows: removing Veil lifts the kill switch and removes the helper service. Linux: so does removing the `.deb`.
- The one-line installers for Windows and Linux stop when a download cannot be checked. The one for Windows runs
  the installer; `$env:VEIL_PORTABLE = "1"` gets the portable copy.
- A build with another `wintun.dll` than the known one fails.

### Fixed

- Windows: reconnecting to a server that stopped answering asked the tunnel's own resolver for its address.
- Windows: with several network adapters, the one that Windows itself uses is chosen.
- Linux: TUN mode did not start on systems with IPv6 turned off.
- Linux: "Launch Veil when I log in" pointed at the AppImage's temporary mount, which is gone after a restart.
- Linux: logging out or `kill` left the system proxy pointing at a closed port. Veil now quits the normal way.

## 2.0.0

The first stable release of the 2.0 line. macOS is the platform this release is for. The Linux and Windows builds are not part of this release.

### Added

- Kill switch on macOS: session, held and boot phases, with the server's addresses kept across a reboot.
- Windows: TUN runs in the Veil helper service (one administrator prompt on the first connection).
- Linux: kill switch in TUN mode (nftables), not yet tested on a live system.

### Fixed

- Windows: the portable zip contains `veil-helper.exe`.
- Kill switch: the server's name is resolved again every 30 seconds while the block holds, and the latency is measured through the addresses the helper lets through.
- Settings → Startup: "Hide the Dock icon" works.

## 2.0.0-beta.2

A prerelease. Fixes the Windows package of beta.1.

### Fixed

- Windows: the portable zip now contains `veil-helper.exe`. Without it TUN mode failed with "veil-helper not found next to Veil.exe".
- Windows kit README: the TUN instructions match the helper-service flow (one UAC prompt on the first TUN connection; the app does not restart as administrator).

## 2.0.0-beta.1

A prerelease. macOS is the platform this release is for. The Linux and Windows builds are attached as they are: they were not tested live for this release.

### Added

- Windows: TUN runs in the Veil helper service. One administrator prompt installs the helper; the app itself does not need to run as administrator. No kill switch on Windows yet: the option is off there.
- Linux: kill switch in TUN mode (nftables), with the same phases as macOS: session, held and boot. Not tested on a live system yet.

### Changed

- Release publishing: beta and rc tags are prereleases, like alpha tags. They never become "latest" and never move the Homebrew cask.

## 2.0.0-alpha.5

### Fixed

- Kill switch on: the server's latency showed "no response" even with the internet working. The ping
  could not resolve the server's name (only the helper may reach DNS while the block holds). Now the
  connected server is measured through the addresses the helper lets through; other servers keep their
  last value until the kill switch is off.

## 2.0.0-alpha.4

### Fixed

- Settings → Startup: "Hide the Dock icon" was refused by the app ("not allowed by ACL"). It works now.
- Kill switch (macOS): after a start from boot, or after the server name failed to resolve, Veil now
  resolves the name again every 30 seconds and switches to the fresh address as soon as it answers.
  Before, a stale saved address could keep the block on everything until the block was turned off.

## 2.0.0-alpha.3

### Fixed

- Kill switch (macOS, TUN): when the server stopped answering, reconnecting was blocked until the
  kill switch was turned off. The helper now gives the engine the server's whole address list, not
  only the first address, and reconnects through "Reconnect" without lifting the block.
- Veil detects a server that does not answer ("server not responding") and offers "Reconnect" in
  the window and the tray. It reconnects by itself at most once per episode, 60 s apart.
- If the server can only be reached at its last known address, Veil says so instead of doing it silently.

### Added

- Settings → Startup: "Hide the Dock icon" (macOS). Off by default. Veil stays in the menu bar.

## Unreleased

### Added

- Kill switch (macOS, TUN): "Keep block on quit" keeps the block after Quit (held state). Off by default.
- Kill switch: "Block after reboot" blocks the internet from boot until Veil starts, using a cache
  of server IPs. It forces "Launch Veil when I log in" on. Off by default.
- Settings: "Direct updates" lets the TUN helper download app updates directly from github.com,
  release-assets.githubusercontent.com and objects.githubusercontent.com. The app still verifies
  the signature. Off by default.
- Kill switch: the local network and AirDrop (`awdl0`) pass in every state.

### Changed

- Kill switch: the block has session, held and boot states. Client exit and engine death leave it
  held, and Stop is sent only explicitly.
- The helper's direct traffic is the only direct traffic while a tunnel runs.

### Fixed (kill switch, phase 1)

- The kill switch is enforced with pf on macOS.
- The helper resolves the servers itself, and the pf rules are safer.
- Rules are no longer lifted when standby is lost or a resume fails.
- The app never drops the block silently and never sends Stop before Start.

## 1.1.1

### Fixed

- macOS: an app rule now also covers the processes that app starts. A `kitty` rule matches
  `curl`, `ssh` and `git` run inside kitty, which previously went direct.

## 1.1.0

### Fixed

- SOCKS5 links now import: `socks://`, `socks5://` and `socks5h://` links with credentials in
  any usual form (base64 or percent-encoded, `@` or `:` in the password, IPv6 hosts, credentials
  in the query, `host:port:user:pass`). A missing port means 1080.
- Telegram SOCKS5 links (`tg://socks` and `t.me/socks`) are accepted. MTProto `tg://proxy` links
  are rejected with a clear message, because MTProto is not supported.
- A single pasted link that cannot be read shows the reason instead of "no supported links found".
  A Telegram proxy link is no longer sent to the subscription downloader.
- `socks4://` links are rejected with a clear message.

## Unreleased

Version 1.0.0-beta.3.

### Fixed

- Subscriptions: a refresh no longer pins (or selects) every server that shares a name with a
  pinned (selected) one; old servers are matched one-to-one, by server settings first, then by a
  name that is unique on both sides.
- Standby (macOS): after "Connect" from standby the app now drops its standby mark; before, the
  standby watch took the helper's "no standby" for a lost one and stopped the TUN a second later
  ("Standby ended: the TUN helper stopped").
- Windows: every PowerShell call and every step of the TUN start is timed in `veil.log`.

Version 1.0.0-beta.2.

### Added

- Settings → Startup: "Launch Veil when I log in" (macOS LaunchAgent, Windows `Run` key; starts
  hidden with `--hidden`) and "Connect when Veil opens" (`launch_at_login`, `auto_connect` in
  `state.json`, both off by default; a failed auto-connect is retried a few times).
- Kill switch (macOS, TUN): the tunnel now comes up on standby when Veil starts, and when the
  switch is turned on while disconnected, so VPN traffic is blocked before the first connection
  too. It needs the installed helper and never asks for the password at start.

- In-app updates on macOS (Settings → Updates): "Check for updates", release notes, "Install and
  restart" with progress. Uses the Rust API of `tauri-plugin-updater` 2.14 (no JS package, no
  `updater:*` permissions for the window). Updates come from the latest GitHub release
  (`latest.json`, HTTPS only), must be newer (semver, prereleases included) and must carry a valid
  minisign signature for exactly that version. The VPN is stopped like on Quit only after the
  download and signature check; no update while connecting, one at a time; then the app restarts.
  Builds without a public key (`UPDATER_PUBKEY` empty) make no update requests.
- "Check for updates at startup" (on by default, `check_updates` in `state.json`): one quiet
  request to github.com per start; a small "Update available" mark in the header.
- Windows: Settings → Updates shows the version and points to the releases page (no self-update).
- `app/build.sh` also writes `dist/Veil.app.tar.gz` and, with `TAURI_SIGNING_PRIVATE_KEY` /
  `TAURI_SIGNING_PRIVATE_KEY_PATH` set, its signature `Veil.app.tar.gz.sig`
  (`cargo tauri signer sign --app-version`); without a key it warns and goes on. `VEIL_SIGN=0`
  skips signing; the build is always `--locked`.
- `app/tools/gen-update-key.sh` (one-time signing key pair in `~/.veil-signing`, prints only the
  public key) and `app/tools/make-latest-json.py` (writes `latest.json`, checks its inputs,
  `--self-test`).
- Release workflow: tag `v*` → build, sign, `latest.json`, `SHA256SUMS`, a published (not draft,
  not prerelease) GitHub release with generated notes, and a bump of the Homebrew tap
  (`orioshavfx/homebrew-veil`, when the `TAP_TOKEN` secret is set). The signing key and password
  reach only the signing step (tauri-cli `=2.12.4`, installed before the build); the build runs
  without them. The workflow fails before publishing when `UPDATER_PUBKEY` is empty or the
  signature does not verify with it for the tagged version (`app/tools/update-sig-check`).
- Installing an update while the VPN is connected or on standby first asks for confirmation in the
  window. If the installation fails after the VPN was stopped, the tray, window and panel show the
  VPN as off, and the error stays visible until the next connection. Before anything is stopped,
  Veil checks that it can replace itself (an app bundle, not App Translocation, not on a
  read-only disk).
- The Beta badge shows the version line from the app version (`1.0.0-beta.2` → "Beta 1.0") and
  is hidden in stable versions.
- Homebrew: `brew install --cask orioshavfx/veil/veil`.

### Changed

- Version 1.0.0-beta.1 (Cargo workspace and `tauri.conf.json`); the main window shows a
  "Beta 1.0" badge next to the name.
- Veil is a client only: no ready-made routing presets and no bundled geo lists. Routing has two
  base modes, "Everything via VPN" (`global`) and "Only selected via VPN" (`selected-only`), plus
  the user's own rules. Old configs with a removed preset (`ru-direct`, `proxy-all`) start as
  `global`.
- `geoip.dat` / `geosite.dat` are no longer bundled with the app or the Windows kit, copied on
  start or downloaded (removed: `app/fetch-geo.sh`, the CLI `geo-update` command and the CLI's
  automatic download). `geosite:` / `geoip:` rules (except the built-in `geoip:private`) work only
  with the user's own files in the data folder; otherwise saving or applying them fails with an
  error naming the folder and the files. After an update from an older version, `geoip.dat` /
  `geosite.dat` left in the data folder by that version stay there and are used like your own
  files; delete them if you do not want them.
- A TUN helper of another Veil version answers a request it does not understand with
  `bad request: unknown variant …`; the app now shows that as a message that says to disconnect
  and connect again (which reinstalls the helper) instead of the bare serde error.
- UI: elements with the `hidden` attribute are hidden even when their class sets a display
  (the kill-switch row could show where it does not apply).

## 0.1.0 (unreleased)

First public preview. macOS is the supported platform.

- Protocols: VLESS (REALITY, Vision), VMess, Trojan, Shadowsocks (AEAD and 2022),
  Hysteria2 (Salamander).
- Share links and subscriptions, routing modes and user rules.
- Proxy mode (macOS system proxy) and TUN mode (root helper, asks for an administrator
  password once).
- Menu bar panel: connect/disconnect, current server with ping, pinned servers.
- Standby (optional kill switch for rules, macOS TUN only, off by default): with "Block sites
  that use VPN while it is off", Disconnect keeps the tunnel and refuses every connection the
  rules send through the VPN (also the automatic VPN fallback of "direct"); direct traffic keeps
  working. Quitting Veil, switching to Proxy mode or turning the option off restores the network.
- TUN follows network changes (interface, gateway, DNS).
- Windows build exists but TUN there is untested on real machines.

### Hardening in this release

- A DNS backup is deleted only when every network service was restored; otherwise the
  unrestored ones stay in it and the restore is retried on the next start.
- The DNS backup is written without following symlinks, with mode 0600.
- `state.json` (links, passwords, subscription URLs) is written with mode 0600 in a 0700
  directory; `veil.log` is created with mode 0600.
- Subscription and geo-list errors no longer put the URL (which may contain a token) into logs.
- Known limitations of the root helper: see `SECURITY.md`.
