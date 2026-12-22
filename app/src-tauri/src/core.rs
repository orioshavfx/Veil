//! Application state behind the UI: profiles, settings and the live connection.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use uuid::Uuid;
use veil_config::store::{AppState, ConnectionMode, Store};
use veil_config::{PRESETS, RoutingRule, Subscription, SubscriptionUsage, geodata, parse_links, subscription};
use veil_engine::rules::Rules;
use veil_engine::{Engine, EngineConfig};

use crate::plan::{Session, Step, UserEvent, cached_notice, decide_auto_reconnect, plan, session_of};

/// `Tun` is the TUN session in the privileged helper (macOS, Linux and Windows); `Proxy` is the
/// in-app engine (Proxy mode).
#[cfg_attr(windows, allow(dead_code))]
enum Conn {
    Proxy { engine: Box<Engine>, sysproxy: bool },
    Tun,
}

pub struct Core {
    store: Store,
    pub state: AppState,
    conn: Option<Conn>,
    /// `conn` is a TUN session on standby (kill switch): shown as disconnected, while the
    /// helper keeps the tunnel and refuses everything that would go through the VPN.
    /// Never saved: a fresh start of the app is plainly "disconnected".
    standby: bool,
    /// Bumped on every entry into standby, so a helper check that started before a
    /// reconnect and a new standby cannot end the new one.
    standby_epoch: u64,
    /// Bumped on every active TUN session start/resume, so a stale helper check cannot
    /// disconnect a newer session.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    tun_epoch: u64,
    connected_at: Option<Instant>,
    last_error: Option<String>,
    /// The TUN session is up but the helper reports that the server does not answer (see
    /// `note_health`). Only ever set for an active TUN session, never on standby.
    stalled: bool,
    /// A note that is not an error: the server is dialled at its last known address.
    notice: Option<String>,
    /// An automatic reconnect was made in the current stall episode (see `auto_reconnect`).
    auto_reconnect_done: bool,
    /// When the last automatic reconnect was made, of any episode (the backoff).
    last_auto_reconnect: Option<Instant>,
    /// Set after the app started an elevated copy of itself and should now quit.
    relaunch: bool,
}

#[derive(Serialize)]
pub struct UiProfile {
    id: Uuid,
    name: String,
    protocol: &'static str,
    security: &'static str,
    address: String,
    port: u16,
    subscription_id: Option<Uuid>,
    latency_ms: Option<u32>,
    pinned: bool,
}

#[derive(Serialize)]
pub struct UiSubscription {
    id: Uuid,
    name: String,
    url: String,
    usage: Option<SubscriptionUsage>,
    last_updated: Option<u64>,
}

#[derive(Serialize)]
pub struct UiState {
    profiles: Vec<UiProfile>,
    subscriptions: Vec<UiSubscription>,
    selected: Option<Uuid>,
    mode: ConnectionMode,
    preset: String,
    presets: Vec<(&'static str, &'static str)>,
    connected: bool,
    /// Disconnected, but the TUN stays on standby and blocks VPN traffic (kill switch).
    standby: bool,
    /// The kill switch setting, and whether this platform offers it (macOS and Linux TUN).
    kill_switch: bool,
    standby_available: bool,
    /// Settings → Updates: check GitHub for a new version at startup (macOS).
    check_updates: bool,
    auto_connect: bool,
    launch_at_login: bool,
    autostart_available: bool,
    /// Kill switch (macOS and Linux): keep the block when quitting.
    keep_block_on_quit: bool,
    /// Kill switch (macOS and Linux): the boot block is armed. It forces `launch_at_login` on.
    block_after_reboot: bool,
    /// macOS: updates download through the helper from GitHub, not through the VPN.
    updates_direct: bool,
    /// macOS: the Dock icon is hidden (Veil lives in the menu bar).
    hide_dock_icon: bool,
    /// Kill switch (macOS): Tailscale's addresses are let through.
    allow_tailscale: bool,
    /// Whether the Dock icon option exists on this platform (macOS only).
    dock_icon_available: bool,
    /// Connected, but the server does not answer: the tunnel is stalled (TUN only).
    stalled: bool,
    /// A note that is not an error, e.g. the server is reached at its last known address.
    notice: Option<String>,
    error: Option<String>,
    port: u16,
    /// `macos` or `windows`, for platform-specific texts in the UI.
    platform: &'static str,
    /// TUN mode: macOS and Linux (privileged helper) and Windows (helper service + wintun.dll).
    tun_available: bool,
}

/// Snapshot of the state shown in the menu bar / tray menu.
pub struct TrayInfo {
    pub connected: bool,
    pub standby: bool,
    pub stalled: bool,
    pub selected: Option<Uuid>,
    pub server_name: String,
    pub protocol: Option<&'static str>,
    pub mode: ConnectionMode,
    pub preset: String,
    pub tun_available: bool,
    /// Servers of the selected profile's subscription (all profiles when it has none).
    pub servers: Vec<(Uuid, String)>,
}

#[derive(Serialize)]
pub struct Traffic {
    upload: u64,
    download: u64,
    seconds: u64,
    connected: bool,
}

#[cfg_attr(windows, allow(dead_code))]
pub enum TrafficSource {
    Proxy(std::sync::Arc<veil_engine::Stats>, u64),
    Tun(u64),
    None,
}

impl TrafficSource {
    pub async fn read(self) -> Traffic {
        let (upload, download, seconds, connected) = match self {
            TrafficSource::Proxy(stats, secs) => {
                (stats.upload.load(Ordering::Relaxed), stats.download.load(Ordering::Relaxed), secs, true)
            }
            TrafficSource::Tun(secs) => {
                let s = tokio::task::spawn_blocking(veil_helper::status).await.ok().and_then(Result::ok);
                let alive = s.as_ref().is_some_and(|s| s.running && !s.standby);
                (s.as_ref().map_or(0, |s| s.upload), s.as_ref().map_or(0, |s| s.download), secs, alive)
            }
            TrafficSource::None => (0, 0, 0, false),
        };
        Traffic { upload, download, seconds, connected }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

impl Core {
    pub fn open() -> Result<Self> {
        Self::open_store(Store::open_default()?)
    }

    fn open_store(store: Store) -> Result<Self> {
        let mut state = store.load()?;
        // Older versions offered geo presets (ru-direct, proxy-all); map any name
        // that is not one of the two base modes onto "global".
        if !PRESETS.iter().any(|(n, _)| *n == state.settings.routing_preset) {
            state.settings.routing_preset = "global".into();
            store.save(&state)?;
        }
        // Leftovers of a crash: put the user's proxy settings back.
        let _ = veil_sysproxy::restore(&store.dir().join("sysproxy-backup.json"));
        // Leftovers of a TUN session that died (Windows): above all the DNS (NRPT) rule,
        // which breaks name resolution for the whole system, this app's Proxy mode
        // included. Runs in a normal, non-elevated start too; a no-op elsewhere.
        // A cheap look first (journal file, registry): PowerShell only when there is a sign.
        let mut last_error = None;
        if veil_sysproxy::tun_leftovers_suspected()
            && let Some(report) = veil_sysproxy::tun_cleanup_if_orphaned()
            && !report.failed.is_empty()
        {
            tracing::warn!("TUN leftovers could not be removed (needs admin: {}): {:?}", report.needs_admin, report.failed);
            last_error = Some(tun_leftover_msg(report.needs_admin).to_string());
            // Ask for the rights right away: an elevated copy removes the rule and exits.
            #[cfg(windows)]
            if report.needs_admin {
                std::thread::spawn(|| {
                    if let Err(e) = win::run_elevated_cleanup() {
                        tracing::warn!("{e:#}");
                    }
                });
            }
        }
        Ok(Self {
            store,
            state,
            conn: None,
            standby: false,
            standby_epoch: 0,
            tun_epoch: 0,
            connected_at: None,
            last_error,
            stalled: false,
            notice: None,
            auto_reconnect_done: false,
            last_auto_reconnect: None,
            relaunch: false,
        })
    }

    fn save(&self) -> Result<()> {
        self.store.save(&self.state)
    }

    fn proxy_backup(&self) -> PathBuf {
        self.store.dir().join("sysproxy-backup.json")
    }

    pub fn snapshot(&self) -> UiState {
        let selected = self.state.selected_profile().map(|p| p.id);
        UiState {
            profiles: self
                .state
                .profiles
                .iter()
                .map(|p| UiProfile {
                    id: p.id,
                    name: p.name.clone(),
                    protocol: p.server.protocol.name(),
                    security: match p.server.security {
                        veil_config::Security::None => "",
                        veil_config::Security::Tls(_) => "tls",
                        veil_config::Security::Reality(_) => "reality",
                    },
                    address: p.server.address.clone(),
                    port: p.server.port,
                    subscription_id: p.subscription_id,
                    latency_ms: p.latency_ms,
                    pinned: p.pinned,
                })
                .collect(),
            subscriptions: self
                .state
                .subscriptions
                .iter()
                .map(|s| UiSubscription {
                    id: s.id,
                    name: s.name.clone(),
                    url: s.url.clone(),
                    usage: s.usage.clone(),
                    last_updated: s.last_updated,
                })
                .collect(),
            selected,
            mode: self.state.settings.mode,
            preset: self.state.settings.routing_preset.clone(),
            presets: PRESETS.to_vec(),
            connected: self.is_connected(),
            standby: self.standby,
            stalled: self.stalled,
            notice: self.notice.clone(),
            kill_switch: self.state.settings.kill_switch,
            standby_available: STANDBY_AVAILABLE,
            check_updates: self.state.settings.check_updates,
            auto_connect: self.state.settings.auto_connect,
            launch_at_login: self.launch_at_login(),
            autostart_available: crate::autostart::AVAILABLE,
            keep_block_on_quit: self.state.settings.keep_block_on_quit,
            block_after_reboot: self.state.settings.block_after_reboot,
            updates_direct: self.state.settings.updates_direct,
            hide_dock_icon: self.state.settings.hide_dock_icon,
            allow_tailscale: self.state.settings.allow_tailscale,
            dock_icon_available: DOCK_ICON_AVAILABLE,
            error: self.last_error.clone(),
            port: self.state.settings.mixed_port,
            platform: std::env::consts::OS,
            tun_available: TUN_AVAILABLE,
        }
    }

    /// True once (and only once) after `connect` started an elevated copy of the app:
    /// the caller must release its single-instance lock and quit.
    pub fn take_relaunch(&mut self) -> bool {
        std::mem::take(&mut self.relaunch)
    }

    /// Connect right after a start with `--connect-tun`: TUN only if the saved mode is TUN.
    pub async fn connect_after_elevation(&mut self) -> Result<()> {
        if self.state.settings.mode != ConnectionMode::Tun || self.conn.is_some() {
            return Ok(());
        }
        self.connect().await
    }

    /// Connected and carrying traffic (a session on standby is not).
    pub fn is_connected(&self) -> bool {
        self.conn.is_some() && !self.standby
    }

    /// Disconnected, with the TUN on standby blocking VPN traffic.
    pub fn is_standby(&self) -> bool {
        self.standby
    }

    /// Connected through TUN, but the server does not answer (see `note_health`).
    pub fn is_stalled(&self) -> bool {
        self.session() == Session::Stalled
    }

    /// The note that is not an error: the server is dialled at its last known address.
    pub fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    fn session(&self) -> Session {
        match &self.conn {
            None => Session::Off,
            Some(conn) => session_of(matches!(conn, Conn::Tun), self.standby, self.stalled),
        }
    }

    /// Whether "Disconnect" may put the session on standby: kill switch on, TUN mode, and
    /// the TUN runs in the helper (macOS), never the in-app engine (Windows).
    fn standby_allowed(&self) -> bool {
        STANDBY_AVAILABLE
            && self.state.settings.kill_switch
            && self.state.settings.mode == ConnectionMode::Tun
            && !matches!(self.conn, Some(Conn::Proxy { .. }))
    }

    /// The error of the last connection attempt (or of a TUN that died), if any.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Shows `msg` like a connection error (window, panel) until the next connection: an
    /// update that failed after it had turned the VPN off.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn set_error(&mut self, msg: String) {
        self.last_error = Some(msg);
    }

    /// What the tray menu shows; cheap to build, no async.
    pub fn tray_info(&self) -> TrayInfo {
        let selected = self.state.selected_profile();
        let sub = selected.and_then(|p| p.subscription_id);
        let servers = self
            .state
            .profiles
            .iter()
            .filter(|p| sub.is_none() || p.subscription_id == sub)
            .map(|p| (p.id, p.name.clone()))
            .collect();
        TrayInfo {
            connected: self.is_connected(),
            standby: self.standby,
            stalled: self.stalled,
            selected: selected.map(|p| p.id),
            server_name: selected.map(|p| p.name.clone()).unwrap_or_default(),
            protocol: selected.map(|p| p.server.protocol.name()),
            mode: self.state.settings.mode,
            preset: self.state.settings.routing_preset.clone(),
            tun_available: TUN_AVAILABLE,
            servers,
        }
    }

    /// Adds share links, or a subscription when given an http(s) URL.
    pub async fn import(&mut self, input: &str) -> Result<String> {
        let input = input.trim();
        if (input.starts_with("http://") || input.starts_with("https://"))
            && !veil_config::is_telegram_proxy_link(input)
        {
            if self.state.subscriptions.iter().any(|s| s.url == input) {
                bail!("this subscription is already added");
            }
            let sub = Subscription {
                id: Uuid::new_v4(),
                name: input.to_string(),
                url: input.to_string(),
                update_interval_hours: 12,
                last_updated: None,
                usage: None,
            };
            let id = sub.id;
            self.state.subscriptions.push(sub);
            match self.refresh_one(id).await {
                Ok((0, skipped)) => {
                    self.state.subscriptions.retain(|s| s.id != id);
                    bail!("the subscription has no supported servers ({skipped} unsupported)")
                }
                Ok((n, skipped)) => {
                    self.save()?;
                    Ok(format!("Subscription added: {n} servers{}", skipped_note(skipped)))
                }
                Err(e) => {
                    self.state.subscriptions.retain(|s| s.id != id);
                    Err(e)
                }
            }
        } else {
            let profiles = parse_links(input);
            if profiles.is_empty() {
                // A single line gets its real parse error; several lines keep the generic message.
                let lines: Vec<&str> = input.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
                if let [only] = lines.as_slice()
                    && let Err(e) = veil_config::parse_link(only)
                {
                    bail!("{e}");
                }
                bail!("no supported links found");
            }
            let n = profiles.len();
            if self.state.selected.is_none() {
                self.state.selected = Some(profiles[0].id);
            }
            self.state.profiles.extend(profiles);
            self.save()?;
            Ok(format!("Added {n} server{}", if n == 1 { "" } else { "s" }))
        }
    }

    /// Returns (servers added, servers skipped as unsupported).
    async fn refresh_one(&mut self, id: Uuid) -> Result<(usize, usize)> {
        let sub = self.state.subscriptions.iter().find(|s| s.id == id).context("no such subscription")?.clone();
        let fetched = subscription::fetch(&sub).await?;
        let n = fetched.profiles.len();
        for reason in &fetched.skipped {
            tracing::info!("skipped server: {reason}");
        }
        let skipped = fetched.skipped.len();
        self.state.replace_subscription_profiles(id, fetched.profiles);
        if self.state.selected_profile().is_none() || self.state.selected.is_none() {
            self.state.selected = self.state.profiles.first().map(|p| p.id);
        }
        let s = self.state.subscriptions.iter_mut().find(|s| s.id == id).unwrap();
        s.last_updated = Some(now());
        s.usage = fetched.usage;
        if let Some(t) = fetched.title {
            s.name = t;
        }
        if let Some(h) = fetched.update_interval_hours {
            s.update_interval_hours = h;
        }
        Ok((n, skipped))
    }

    pub async fn refresh_subscriptions(&mut self, only_due: bool) -> Result<String> {
        let ids: Vec<Uuid> = self
            .state
            .subscriptions
            .iter()
            .filter(|s| !only_due || subscription::is_due(s))
            .map(|s| s.id)
            .collect();
        let mut errors = Vec::new();
        let mut total = 0;
        let mut skipped = 0;
        for id in ids {
            match self.refresh_one(id).await {
                Ok((n, s)) => {
                    total += n;
                    skipped += s;
                }
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        self.save()?;
        if errors.is_empty() {
            Ok(format!("Updated: {total} servers{}", skipped_note(skipped)))
        } else {
            bail!("{}", errors.join("; "))
        }
    }

    pub fn delete_subscription(&mut self, id: Uuid) -> Result<()> {
        self.state.subscriptions.retain(|s| s.id != id);
        self.state.profiles.retain(|p| p.subscription_id != Some(id));
        self.save()
    }

    pub fn toggle_pin(&mut self, id: Uuid) -> Result<()> {
        let p = self.state.profiles.iter_mut().find(|p| p.id == id).context("no such profile")?;
        p.pinned = !p.pinned;
        self.save()
    }

    /// A geosite list with all domains of the service `domain` belongs to, from
    /// the user's own geosite.dat; `None` when there is no such file.
    pub async fn suggest_geosite(&self, domain: &str) -> Result<Option<String>> {
        let path = self.store.dir().join("geosite.dat");
        if !path.exists() {
            return Ok(None);
        }
        let domain = domain.to_string();
        tokio::task::spawn_blocking(move || veil_engine::geo::suggest_geosite(&path, &domain)).await?
    }

    pub fn delete_profile(&mut self, id: Uuid) -> Result<()> {
        self.state.profiles.retain(|p| p.id != id);
        if self.state.selected == Some(id) {
            self.state.selected = self.state.profiles.first().map(|p| p.id);
        }
        self.save()
    }

    pub async fn select(&mut self, id: Uuid) -> Result<()> {
        let profile = self.state.profiles.iter().find(|p| p.id == id).context("no such profile")?.clone();
        self.state.selected = Some(id);
        self.save()?;
        tracing::info!("switching to {}", profile.name);
        let boot_server = profile.server.clone();
        // Swap the server inside the running session; no reconnect.
        match &self.conn {
            Some(Conn::Proxy { engine, .. }) => engine.set_server(profile.server).await?,
            Some(Conn::Tun) => {
                let req = veil_helper::Request::Update {
                    server: Some(Box::new(profile.server)),
                    routing: None,
                    geo_dir: self.store.dir().to_path_buf(),
                };
                tokio::task::spawn_blocking(move || veil_helper::call(&req)).await??;
            }
            None => {}
        }
        // The boot block caches the server's addresses, so it follows the selection.
        if self.state.settings.block_after_reboot {
            self.refresh_boot_block(boot_server).await;
        }
        Ok(())
    }

    /// Re-arms the boot block for `server` (the helper keeps the old cache when it cannot resolve
    /// the new one, and says so). A failure is shown; nothing is lifted here.
    async fn refresh_boot_block(&mut self, server: veil_config::ServerConfig) {
        if let Err(e) = persist_boot_block(true, Some(server)).await {
            tracing::warn!("block after reboot: {e:#}");
            self.last_error = Some(format!("The block after reboot does not use the selected server yet: {e:#}"));
        }
    }

    pub async fn set_mode(&mut self, mode: ConnectionMode) -> Result<()> {
        let previous = self.state.settings.mode;
        // The kill switch blocks everything outside the tunnel, which the Proxy mode does not
        // use. Leaving TUN would lift it, so the switch is refused until the kill switch is off.
        if self.state.settings.kill_switch && previous == ConnectionMode::Tun && !matches!(mode, ConnectionMode::Tun) {
            bail!("Turn the kill switch off before switching to Proxy mode: it blocks traffic outside the tunnel.");
        }
        let was_connected = self.is_connected();
        self.state.settings.mode = mode;
        self.save()?;
        // A session on standby ends for good when the mode leaves TUN.
        self.settings_changed().await;
        if self.conn.is_none() {
            self.start_in_standby().await;
        }
        let Err(e) = self.reconnect_if_connected().await else { return Ok(()) };
        // The new mode could not start (UAC declined, wintun.dll missing, ...): go back to the
        // old mode and its connection, so the user is not left offline with a mode that cannot work.
        if was_connected && self.conn.is_none() {
            self.state.settings.mode = previous;
            let _ = self.save();
            if self.connect().await.is_ok() {
                self.last_error = Some(format!("{e:#}"));
            }
        }
        Err(e)
    }

    pub async fn set_preset(&mut self, name: &str) -> Result<()> {
        if !PRESETS.iter().any(|(n, _)| *n == name) {
            bail!("unknown routing mode {name}");
        }
        self.state.settings.routing_preset = name.to_string();
        self.save()?;
        self.apply_routing().await
    }

    pub fn rules(&self) -> Vec<RoutingRule> {
        self.state.settings.custom_rules.clone()
    }

    /// Replaces the user's rules; they apply to the running session immediately.
    pub async fn set_rules(&mut self, rules: Vec<RoutingRule>) -> Result<()> {
        let mut settings = self.state.settings.clone();
        settings.custom_rules = rules;
        let routing = settings.routing();
        geodata::ensure_available(&routing, self.store.dir())?;
        // Reject bad entries (IP typos, unknown geosite codes) before saving.
        Rules::compile(&routing, self.store.dir()).context("invalid rule")?;
        self.state.settings = settings;
        self.save()?;
        self.apply_routing().await
    }

    async fn apply_routing(&mut self) -> Result<()> {
        if self.conn.is_none() {
            return Ok(());
        }
        let routing = self.state.settings.routing();
        geodata::ensure_available(&routing, self.store.dir())?;
        match &self.conn {
            Some(Conn::Proxy { engine, .. }) => engine.set_routing(&routing, self.store.dir())?,
            Some(Conn::Tun) => {
                let req = veil_helper::Request::Update {
                    server: None,
                    routing: Some(routing),
                    geo_dir: self.store.dir().to_path_buf(),
                };
                tokio::task::spawn_blocking(move || veil_helper::call(&req)).await??;
            }
            None => {}
        }
        Ok(())
    }

    /// Turns the kill switch on or off. Off while on standby: the tunnel is removed and the
    /// system is back to normal at once.
    pub async fn set_kill_switch(&mut self, on: bool) -> Result<()> {
        let was_on = self.state.settings.kill_switch;
        // The boot block belongs to the kill switch: it is disarmed with it (no rule is lifted
        // here; a failure keeps the kill switch on and says why).
        if !on && self.state.settings.block_after_reboot {
            self.set_block_after_reboot(false).await?;
        }
        self.state.settings.kill_switch = on;
        self.save()?;
        self.settings_changed().await;
        // Nothing connected: the block starts now, not only after the first connection.
        if on && self.conn.is_none() {
            self.start_in_standby().await;
        }
        // Off with nothing connected: lift rules that a session which died may have left behind.
        if !on && self.conn.is_none() {
            lift_kill_switch().await;
        }
        // Changed while a TUN tunnel runs: its pf rules were set (or not) at its start, so it
        // has to start again. The new Start sets or clears the rules.
        if was_on != on
            && matches!(self.conn, Some(Conn::Tun))
            && !self.standby
            && cfg!(any(target_os = "macos", target_os = "linux"))
        {
            if on {
                // Enabling: the new Start sets the rules in place of the running tunnel's, with no gap.
                return self.replace_tun_session().await;
            }
            // Disabling (lift path L1: the user turns the kill switch off): the rules must go, and
            // only a Stop removes them, so the tunnel restarts.
            self.disconnect().await;
            self.connect().await?;
        }
        Ok(())
    }

    /// Settings → Kill switch: "Allow Tailscale". The rules are set at the start of a tunnel, so a
    /// running one (connected or on standby) is replaced, with no gap in the block.
    pub async fn set_allow_tailscale(&mut self, on: bool) -> Result<()> {
        if self.state.settings.allow_tailscale == on {
            return Ok(());
        }
        self.state.settings.allow_tailscale = on;
        self.save()?;
        if !matches!(self.conn, Some(Conn::Tun)) || !self.kill_switch_enforced() {
            return Ok(());
        }
        if !self.standby {
            return self.replace_tun_session().await;
        }
        self.drop_tun_locally();
        self.start_in_standby().await;
        Ok(())
    }

    /// Settings → Startup: connect as soon as the app opens.
    pub fn set_auto_connect(&mut self, on: bool) -> Result<()> {
        self.state.settings.auto_connect = on;
        self.save()
    }

    /// Settings → Startup: start the app at login. The system entry is changed first and the
    /// setting follows only when that worked, so the switch never shows a state that is not real.
    pub fn set_launch_at_login(&mut self, on: bool) -> Result<()> {
        // The boot block needs Veil to start at login: it stays on while the block is armed.
        if !on && self.state.settings.block_after_reboot {
            bail!("Turn off “Block after reboot” first: it needs Veil to start at login.");
        }
        crate::autostart::set(on)?;
        self.state.settings.launch_at_login = on;
        self.save()
    }

    /// Whether Veil starts at login: the setting, or forced on by the armed boot block.
    fn launch_at_login(&self) -> bool {
        self.state.settings.launch_at_login || self.state.settings.block_after_reboot
    }

    /// Start of the app: the autostart entry points at the app as it is now (it may have moved).
    pub fn refresh_autostart(&self) {
        if self.launch_at_login()
            && let Err(e) = crate::autostart::set(true)
        {
            tracing::warn!("autostart entry: {e:#}");
        }
    }

    /// Settings → Kill switch: keep the block when Veil quits (see `quit`).
    pub fn set_keep_block_on_quit(&mut self, on: bool) -> Result<()> {
        self.state.settings.keep_block_on_quit = on;
        self.save()
    }

    /// Whether the Dock icon is hidden. Read at startup and by the settings screen.
    pub fn hide_dock_icon(&self) -> bool {
        self.state.settings.hide_dock_icon
    }

    /// Settings → General: hide the Dock icon (macOS). The caller applies the change to the app
    /// (`main.rs` `apply_dock_icon`); this only stores it.
    pub fn set_hide_dock_icon(&mut self, on: bool) -> Result<()> {
        if !DOCK_ICON_AVAILABLE {
            bail!("Hiding the Dock icon is available on macOS only.");
        }
        self.state.settings.hide_dock_icon = on;
        self.save()
    }

    /// Settings → Kill switch: "Block after reboot". On: the helper caches the server's addresses
    /// and restores a server-only block at boot until Veil starts; Veil then starts at login.
    /// Off: the cache is deleted. Nothing is saved, and no login item changed, unless the helper
    /// has answered; a failed "off" keeps the setting on, because the boot block would stay.
    pub async fn set_block_after_reboot(&mut self, on: bool) -> Result<()> {
        if !BOOT_BLOCK_AVAILABLE {
            bail!("Block after reboot is available on macOS and Linux only.");
        }
        if !on {
            persist_boot_block(false, None)
                .await
                .context("the block after reboot stays on: the TUN helper did not turn it off")?;
            self.state.settings.block_after_reboot = false;
            return self.save();
        }
        if !self.state.settings.kill_switch {
            bail!("Turn on the kill switch first: the block after reboot is the kill switch's block.");
        }
        let server = self.state.selected_profile().context("add a server first")?.server.clone();
        ensure_helper().await?;
        persist_boot_block(true, Some(server)).await?;
        // Login start first: the boot block without it would never be lifted by starting Veil.
        if let Err(e) = crate::autostart::set(true) {
            let _ = persist_boot_block(false, None).await;
            return Err(e.context("Block after reboot needs Veil to start at login, and that could not be set"));
        }
        self.state.settings.block_after_reboot = true;
        self.state.settings.launch_at_login = true;
        if let Err(e) = self.save() {
            let _ = persist_boot_block(false, None).await;
            return Err(e);
        }
        Ok(())
    }

    /// Settings → Updates: download updates through the helper from GitHub (see `updater`). The
    /// helper must accept the change first; "off" is sent too, but a helper that cannot be
    /// reached does not keep the setting on.
    pub async fn set_updates_direct(&mut self, on: bool) -> Result<()> {
        if on {
            if !BOOT_BLOCK_AVAILABLE {
                bail!("Direct updates are available on macOS and Linux only.");
            }
            send_github_direct(true)
                .await
                .context("the TUN helper did not accept the change: connect once in TUN mode so it is installed, then try again")?;
        } else if let Err(e) = send_github_direct(false).await {
            tracing::warn!("GitHub updates direct off: {e:#}");
        }
        self.state.settings.updates_direct = on;
        self.save()
    }

    /// Start of the app: the helper's GitHub exception follows the setting. The helper keeps its
    /// flag when the app quits, so this is sent in both directions. Failures are logged only.
    pub async fn sync_github_direct(&self) {
        if !BOOT_BLOCK_AVAILABLE {
            return;
        }
        if let Err(e) = send_github_direct(self.state.settings.updates_direct).await {
            tracing::warn!("GitHub updates direct: {e:#}");
        }
    }

    /// Settings → Updates: the startup check on or off.
    pub fn set_check_updates(&mut self, on: bool) -> Result<()> {
        self.state.settings.check_updates = on;
        self.save()
    }

    /// After a change of mode or kill switch: a standby that is no longer allowed ends.
    /// Lift path L3: only reached with the kill switch off (leaving TUN is refused while it is on).
    async fn settings_changed(&mut self) {
        if plan(self.session(), UserEvent::SettingsChanged, self.standby_allowed()) == Step::Stop {
            tracing::info!("standby no longer allowed by the settings: stopping TUN");
            self.disconnect().await;
        }
    }

    /// The mode changed while connected: the session is started again with the new mode.
    async fn reconnect_if_connected(&mut self) -> Result<()> {
        if !self.is_connected() {
            return Ok(());
        }
        if matches!(self.conn, Some(Conn::Tun)) && self.kill_switch_enforced() {
            return self.replace_tun_session().await;
        }
        // Not enforced (kill switch off, or a Proxy session): the normal restart. A Stop lifts
        // the rules only where the kill switch is off (lift path L1).
        self.disconnect().await;
        self.connect().await
    }

    /// Starts the TUN session again in place of the running one, for a change that needs new
    /// rules: the kill switch turned on, or the mode changed (F5). No Stop comes first: Start
    /// replaces the helper's rules in one step, so nothing is open in between. If the new Start
    /// fails, the old session may still run in the helper, so it is tracked again rather than
    /// forgotten, and the message says what is known.
    async fn replace_tun_session(&mut self) -> Result<()> {
        self.drop_tun_locally();
        let Err(e) = self.connect().await else { return Ok(()) };
        let helper = tokio::task::spawn_blocking(veil_helper::status).await.ok().and_then(Result::ok);
        match helper {
            Some(s) if s.running => {
                self.conn = Some(Conn::Tun);
                self.standby = s.standby;
                self.tun_epoch += 1;
                self.last_error = Some(format!(
                    "Restarting the VPN failed ({e:#}). The VPN session that was running is still on, and is shown that way."
                ));
            }
            _ => {
                let maybe_blocked = if self.state.settings.kill_switch { " Traffic may still be blocked by the kill switch." } else { "" };
                self.last_error = Some(format!("Restarting the VPN failed ({e:#}). The helper no longer runs a VPN session.{maybe_blocked}"));
            }
        }
        Err(e)
    }

    pub async fn connect(&mut self) -> Result<()> {
        let _connecting = ConnectingFlag::raise();
        self.last_error = None;
        tracing::info!(
            "connecting: mode {:?}, server {:?}",
            self.state.settings.mode,
            self.state.selected_profile().map(|p| &p.name)
        );
        let result = self.connect_inner().await;
        match &result {
            Ok(()) if self.relaunch => tracing::info!("restarting as administrator"),
            Ok(()) => tracing::info!("connected"),
            Err(e) => tracing::error!("connect failed: {e:#}"),
        }
        if let Err(e) = &result {
            self.last_error = Some(format!("{e:#}"));
        }
        result
    }

    async fn connect_inner(&mut self) -> Result<()> {
        let profile = self.state.selected_profile().context("add a server first")?.clone();
        let routing = self.state.settings.routing();
        geodata::ensure_available(&routing, self.store.dir())?;
        match plan(self.session(), UserEvent::Connect, self.standby_allowed()) {
            Step::Nothing => return Ok(()),
            // A stalled tunnel: the helper dials the server again, TUN and kill switch stay.
            Step::Reconnect => return self.reconnect_tun(&profile.server).await,
            Step::Resume => match self.resume(&profile.server, &routing).await {
                Ok(()) => {
                    // The helper let VPN traffic through again: the app must not go on
                    // treating the session as standby (the standby watch would then call the
                    // helper's "no standby" a lost one and stop the TUN a second later).
                    self.standby = false;
                    self.clear_stall();
                    self.tun_epoch += 1;
                    self.connected_at = Some(Instant::now());
                    return Ok(());
                }
                // The helper lost the session (restarted, say): start from scratch.
                Err(e) => {
                    tracing::warn!("cannot leave standby ({e:#}): starting the tunnel again");
                    // Not disconnect(): its Stop would lift the kill switch rules before the new
                    // Start has put its own in place. Start replaces the rules in one step.
                    self.drop_tun_locally();
                }
            },
            // Lift path L5: only when standby is not allowed, i.e. the kill switch is off.
            Step::Restart => self.disconnect().await,
            Step::Start | Step::EnterStandby | Step::Stop => {}
        }
        let port = self.state.settings.mixed_port;
        match self.state.settings.mode {
            ConnectionMode::Proxy => {
                let engine = Engine::start(EngineConfig {
                    listen: SocketAddr::from(([127, 0, 0, 1], port)),
                    server: profile.server,
                    routing,
                    geo_dir: self.store.dir().to_path_buf(),
                    tun: None,
                    endpoints: None,
                })
                .await?;
                let sysproxy = self.state.settings.set_system_proxy;
                if sysproxy && let Err(e) = veil_sysproxy::enable("127.0.0.1", port, &self.proxy_backup()) {
                    let _ = veil_sysproxy::restore(&self.proxy_backup());
                    engine.stop().await;
                    return Err(e.context("could not enable the system proxy"));
                }
                #[cfg(windows)]
                if sysproxy {
                    veil_sysproxy::spawn_proxy_guard("127.0.0.1", port, &self.proxy_backup());
                }
                self.conn = Some(Conn::Proxy { engine: Box::new(engine), sysproxy });
            }
            ConnectionMode::Tun => {
                if !TUN_AVAILABLE {
                    bail!("TUN mode is not available on this system yet; switch to Proxy mode");
                }
                // Windows: the TUN runs in the helper service, as on the other systems; this
                // process never starts a TUN engine. The system proxy stays off in TUN mode.
                #[cfg(windows)]
                {
                    // Before any prompt: a setup that cannot work must not ask for administrator rights.
                    win::check_wintun()?;
                    let helper = helper_binary()?;
                    // One administrator prompt when the helper is missing or is not the one this
                    // app ships. A declined prompt ends the connect here, before anything starts.
                    tokio::task::spawn_blocking(move || win::ensure_helper(&helper)).await??;
                    let req = veil_helper::Request::Start {
                        server: Box::new(profile.server),
                        routing,
                        geo_dir: self.store.dir().to_path_buf(),
                        mixed_port: port,
                        routes: veil_helper::TunRoutes::All,
                        standby: false,
                        killswitch: self.standby_allowed(),
                        tailscale: self.state.settings.allow_tailscale,
                    };
                    tokio::task::spawn_blocking(move || veil_helper::call(&req)).await??;
                    self.conn = Some(Conn::Tun);
                    self.clear_stall();
                    self.tun_epoch += 1;
                }
                #[cfg(not(windows))]
                {
                    let helper = helper_binary()?;
                    let shipped = helper.clone();
                    if !tokio::task::spawn_blocking(move || veil_helper::is_current(&shipped)).await? {
                        tracing::info!("installing helper from {}", helper.display());
                        tokio::task::spawn_blocking(move || veil_helper::install(&helper))
                            .await?
                            .context("could not install the helper")?;
                    }
                    let req = veil_helper::Request::Start {
                        server: Box::new(profile.server),
                        routing,
                        geo_dir: self.store.dir().to_path_buf(),
                        mixed_port: port,
                        routes: veil_helper::TunRoutes::All,
                        standby: false,
                        killswitch: self.standby_allowed(),
                        tailscale: self.state.settings.allow_tailscale,
                    };
                    tokio::task::spawn_blocking(move || veil_helper::call(&req)).await??;
                    self.conn = Some(Conn::Tun);
                    self.clear_stall();
                    self.tun_epoch += 1;
                }
            }
        }
        self.connected_at = Some(Instant::now());
        Ok(())
    }

    /// Kill switch on, TUN mode, nothing connected (app start, or the setting just changed):
    /// the tunnel comes up already on standby, so VPN traffic is blocked before the first
    /// connection as well. Quiet on purpose: it never asks for the helper password (without an
    /// installed, current helper nothing happens) and a failure only goes to the log.
    #[cfg(not(windows))]
    pub async fn start_in_standby(&mut self) {
        if !self.standby_allowed() || self.conn.is_some() {
            return;
        }
        let Some(profile) = self.state.selected_profile().cloned() else {
            self.kill_switch_unavailable("no server is selected");
            return;
        };
        let routing = self.state.settings.routing();
        if let Err(e) = geodata::ensure_available(&routing, self.store.dir()) {
            self.kill_switch_unavailable(&format!("{e:#}"));
            return;
        }
        let helper = match helper_binary() {
            Ok(h) => h,
            Err(e) => {
                self.kill_switch_unavailable(&format!("{e:#}"));
                return;
            }
        };
        if !tokio::task::spawn_blocking(move || veil_helper::is_current(&helper)).await.unwrap_or(false) {
            self.kill_switch_unavailable("the helper is not installed or is out of date");
            return;
        }
        let req = veil_helper::Request::Start {
            server: Box::new(profile.server),
            routing,
            geo_dir: self.store.dir().to_path_buf(),
            mixed_port: self.state.settings.mixed_port,
            routes: veil_helper::TunRoutes::All,
            standby: true,
            killswitch: true,
            tailscale: self.state.settings.allow_tailscale,
        };
        let r = tokio::task::spawn_blocking(move || helper_ok(veil_helper::call(&req)?))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r);
        match r {
            Ok(()) => {
                self.conn = Some(Conn::Tun);
                self.standby = true;
                self.clear_stall();
                self.standby_epoch += 1;
                self.connected_at = None;
                // The helper accepted Start, which engages the block: the "not confirmed" note is over.
                if self.last_error.as_deref().is_some_and(|e| e.starts_with(BLOCK_UNCONFIRMED)) {
                    self.last_error = None;
                }
                tracing::info!("standby before the first connection: VPN traffic blocked");
            }
            Err(e) => self.kill_switch_unavailable(&format!("{e:#}")),
        }
    }

    /// The block could not be confirmed: the kill switch is on but the helper did not engage it.
    /// Rules from an earlier session may still block, and nothing here checks pf, so the message
    /// claims neither that traffic is blocked nor that it is not. The background retry (see the
    /// helper watch in `main`) tries again.
    #[cfg(not(windows))]
    fn kill_switch_unavailable(&mut self, reason: &str) {
        tracing::warn!("kill switch block not confirmed: {reason}");
        self.last_error = Some(format!("{BLOCK_UNCONFIRMED} ({reason}). Veil keeps trying in the background."));
    }

    /// The kill switch is on and no session holds the block (nothing connected, not on standby).
    /// The helper watch in `main` calls `start_in_standby` again while this holds.
    #[cfg_attr(windows, allow(dead_code))]
    pub fn block_missing(&self) -> bool {
        self.standby_allowed() && self.conn.is_none()
    }

    /// Windows has no standby yet (the kill switch is unavailable there in this stage).
    #[cfg(windows)]
    pub async fn start_in_standby(&mut self) {}

    /// Leaves standby: the current server and rules first (they may have changed while the
    /// VPN was off), then VPN connections are let through again.
    async fn resume(&self, server: &veil_config::ServerConfig, routing: &veil_config::RoutingConfig) -> Result<()> {
        let update = veil_helper::Request::Update {
            server: Some(Box::new(server.clone())),
            routing: Some(routing.clone()),
            geo_dir: self.store.dir().to_path_buf(),
        };
        tokio::task::spawn_blocking(move || {
            helper_ok(veil_helper::call(&update)?)?;
            helper_ok(veil_helper::call(&veil_helper::Request::Standby { on: false })?)
        })
        .await??;
        tracing::info!("standby off: connected");
        Ok(())
    }

    /// The app is quitting. With the kill switch enforced and "keep block on quit" on, the tunnel
    /// stops and the helper keeps the block as held (`Release`, which never flushes): nothing is
    /// lifted. Otherwise everything stops, a session on standby included, and the system gets its
    /// normal network back.
    ///
    /// Lift path Q: an explicit quit with "keep block on quit" off lifts the kill switch rules
    /// (`Stop`, through `lift_kill_switch` or `disconnect`).
    pub async fn quit(&mut self) {
        if self.kill_switch_enforced() && self.state.settings.keep_block_on_quit {
            tracing::info!("quitting with the kill switch on: its block stays in place");
            if let Err(e) = release_kill_switch().await {
                // Never Stop instead: the rules stay as they are, and the helper ends the tunnel itself.
                tracing::warn!("keeping the block on quit: {e:#}");
            }
            self.drop_tun_locally();
            return;
        }
        if plan(self.session(), UserEvent::Quit, self.standby_allowed()) == Step::Stop {
            self.disconnect().await;
        } else if self.kill_switch_enforced() {
            // Nothing connected, but rules left by an earlier session may still block.
            lift_kill_switch().await;
        }
    }

    /// Quit for an update restart: the app is replaced and started again.
    ///
    /// With the kill switch enforced nothing is stopped here. This process only forgets its
    /// session; the helper ends the tunnel when the process is gone and keeps the block until
    /// the new app engages it again (restart path R: a restart keeps the block). Otherwise this
    /// is `quit`. Returns true when the block was kept.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub async fn prepare_restart(&mut self) -> bool {
        if self.kill_switch_enforced() {
            tracing::info!("restarting with the kill switch on: its block stays in place");
            self.drop_tun_locally();
            return true;
        }
        self.quit().await;
        false
    }

    /// With the kill switch enforced, an update downloads only through a running VPN: the
    /// block refuses every other route, and there is no direct route for updates yet.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn update_waits_for_vpn(&self) -> bool {
        self.kill_switch_enforced() && !self.is_connected()
    }

    /// The kill switch is enforced by packet filter rules (pf on macOS, nftables on Linux) that
    /// survive the app and helper dying. Only in TUN mode with the setting on.
    fn kill_switch_enforced(&self) -> bool {
        cfg!(any(target_os = "macos", target_os = "linux")) && self.standby_allowed()
    }

    /// The user's "Disconnect" (button, tray, panel). With the kill switch on in TUN mode the
    /// tunnel goes on standby; if that fails, it is stopped completely, as without it:
    /// never a blocked system that the app does not know about.
    pub async fn turn_off(&mut self) {
        match plan(self.session(), UserEvent::Disconnect, self.standby_allowed()) {
            Step::EnterStandby => {
                tracing::info!("disconnecting to standby (kill switch)");
                let r = tokio::task::spawn_blocking(|| {
                    helper_ok(veil_helper::call(&veil_helper::Request::Standby { on: true })?)
                })
                .await
                .map_err(anyhow::Error::from)
                .and_then(|r| r);
                match r {
                    Ok(()) => {
                        self.standby = true;
                        self.clear_stall();
                        self.standby_epoch += 1;
                        self.connected_at = None;
                        tracing::info!("standby: VPN traffic blocked");
                    }
                    Err(e) => {
                        // Never lift the kill switch on a failed disconnect: the tunnel stays up
                        // and the user is told why. Disconnect can be tried again.
                        tracing::error!("standby failed ({e:#}): the tunnel stays up");
                        self.last_error = Some(format!(
                            "Could not switch to the kill switch standby ({e:#}). The VPN is still on."
                        ));
                    }
                }
            }
            // Lift path L5: plan gives Stop here only without standby, i.e. the kill switch is off.
            Step::Stop => self.disconnect().await,
            // Nothing is connected, but the kill switch is on: block again, not leave the system open.
            Step::Nothing if self.conn.is_none() && self.standby_allowed() => self.start_in_standby().await,
            _ => {}
        }
    }

    /// Stops everything (also a session on standby) and restores the system: quitting,
    /// switching modes, or turning the kill switch off.
    ///
    /// A TUN session sends `Stop`, which lifts the kill switch rules. With the kill switch on,
    /// these are the only callers that may reach it (every lift path, see also `lift_kill_switch`):
    /// - `quit` (path Q, an explicit quit with "keep block on quit" off);
    /// - `set_kill_switch(false)` (L1), `settings_changed` (L3), `connect_inner` restart and
    ///   `turn_off` stop (L5): all three only when standby is not allowed, i.e. the kill switch is off;
    /// - `reconnect_if_connected`, `standby_lost`: only where the kill switch is not enforced
    ///   (macOS and Linux alike); with it on, `replace_tun_session` and `start_in_standby` are used.
    pub async fn disconnect(&mut self) {
        if self.conn.is_some() {
            tracing::info!("disconnecting");
        }
        self.standby = false;
        self.clear_stall();
        match self.conn.take() {
            Some(Conn::Proxy { engine, sysproxy }) => {
                if sysproxy && let Err(e) = veil_sysproxy::restore(&self.proxy_backup()) {
                    tracing::error!("restoring system proxy: {e:#}");
                }
                engine.stop().await;
            }
            Some(Conn::Tun) => {
                let r = tokio::task::spawn_blocking(|| veil_helper::call(&veil_helper::Request::Stop)).await;
                if let Ok(Err(e)) = r {
                    tracing::error!("stopping TUN: {e:#}");
                }
            }
            None => {}
        }
        self.connected_at = None;
        tracing::info!("disconnected");
    }

    /// Clears the "TUN leftovers" error once they are gone (removed by the elevated copy,
    /// by veil-rescue.ps1 or by hand). Cheap: no PowerShell. True when the error was cleared.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn recheck_tun_leftovers(&mut self) -> bool {
        let shown = self.last_error.as_deref().is_some_and(|e| e == tun_leftover_msg(true) || e == tun_leftover_msg(false));
        if shown && self.conn.is_none() && !veil_sysproxy::tun_leftovers_suspected() {
            tracing::info!("TUN leftovers are gone");
            self.last_error = None;
            return true;
        }
        false
    }

    /// Disconnects when the TUN packet loop has died on its own, so the UI stops showing
    /// a tunnel that carries nothing. True when that happened.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub async fn reap_dead_tun(&mut self) -> bool {
        let dead = matches!(&self.conn, Some(Conn::Proxy { engine, .. }) if engine.tun_failed());
        if dead {
            tracing::error!("the TUN tunnel stopped on its own: disconnecting");
            self.disconnect().await;
            self.last_error = Some("The TUN tunnel stopped unexpectedly and Veil disconnected. Connect again.".into());
        }
        dead
    }

    /// The standby to watch (see [`standby_check`]), taken under the lock so the helper
    /// query runs without it: `None` when there is no standby (or none on this platform).
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub fn standby_token(&self) -> Option<u64> {
        (STANDBY_AVAILABLE && self.standby && matches!(self.conn, Some(Conn::Tun))).then_some(self.standby_epoch)
    }

    /// The helper no longer holds the standby that `token` names (it stopped, restarted or
    /// lost its TUN): stop what is left and say so instead of showing a block that is not
    /// there. False when that standby already ended some other way.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub async fn standby_lost(&mut self, token: u64) -> bool {
        if self.standby_token() != Some(token) {
            return false;
        }
        // The kill switch is kernel rules (pf on macOS, nftables on Linux), and they outlive the
        // helper's standby. Nothing is lifted here: a new standby (Start) replaces the rules in one
        // step. The block is reported as held only once that Start has succeeded. Linux takes this
        // path too.
        if self.kill_switch_enforced() {
            tracing::error!("the helper no longer holds the standby: blocking again");
            self.drop_tun_locally();
            self.start_in_standby().await;
            if self.standby {
                self.last_error = Some(KILL_SWITCH_HOLDS_MSG.into());
            } else {
                self.prefix_last_error("The VPN connection stopped.");
            }
        } else {
            // Kill switch off: the standby is not a block, so Stop ends it (lift path L3; with the
            // kill switch off, L1).
            tracing::error!("the helper no longer holds the standby: stopping TUN");
            self.disconnect().await;
            self.last_error = Some(STANDBY_LOST_MSG.into());
        }
        true
    }

    /// Puts `prefix` in front of the message shown now.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    fn prefix_last_error(&mut self, prefix: &str) {
        let rest = self.last_error.take().unwrap_or_default();
        self.last_error = Some(format!("{prefix} {rest}").trim_end().to_string());
    }

    /// Forgets the TUN connection without telling the helper. Used where the helper already
    /// dropped its tunnel and the kill switch rules must stay: a helper Stop would lift them.
    fn drop_tun_locally(&mut self) {
        self.standby = false;
        self.clear_stall();
        self.conn = None;
        self.connected_at = None;
    }

    /// Forgets the stall state: the session it belonged to is gone, on standby, or replaced.
    fn clear_stall(&mut self) {
        self.stalled = false;
        self.notice = None;
        self.auto_reconnect_done = false;
    }

    /// The helper watch reports the health of the active TUN session that `token` names: stalled
    /// (the UI then says the server does not answer) or not, and the note about the address in
    /// use. True when what is shown changed.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub fn note_health(&mut self, token: u64, stalled: bool, notice: Option<String>) -> bool {
        if self.tun_token() != Some(token) {
            return false;
        }
        let changed = self.stalled != stalled || self.notice != notice;
        if stalled && !self.stalled {
            tracing::warn!("the VPN server does not answer: the tunnel is stalled");
        } else if !stalled && self.stalled {
            tracing::info!("the VPN server answers again");
        }
        self.stalled = stalled;
        self.notice = notice;
        if !stalled {
            // The episode is over: a later stall may reconnect automatically once more.
            self.auto_reconnect_done = false;
        }
        changed
    }

    /// Called by the helper watch while the tunnel is stalled: reconnects by itself, at most once
    /// per stall episode, and only when connections fail rather than the server being silent
    /// (see `decide_auto_reconnect`). True when a reconnect was made.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub async fn auto_reconnect(&mut self, token: u64, failing: bool) -> bool {
        if self.tun_token() != Some(token) {
            return false;
        }
        let since = self.last_auto_reconnect.map(|t| t.elapsed());
        if !decide_auto_reconnect(self.stalled, failing, self.auto_reconnect_done, since) {
            return false;
        }
        self.auto_reconnect_done = true;
        self.last_auto_reconnect = Some(Instant::now());
        let Some(profile) = self.state.selected_profile().cloned() else {
            return false;
        };
        tracing::info!("the tunnel is stalled and connections fail: reconnecting");
        if let Err(e) = self.reconnect_tun(&profile.server).await {
            tracing::warn!("automatic reconnect: {e:#}");
        }
        true
    }

    /// A stalled session that is asked to connect: the helper re-resolves the server and dials the
    /// addresses it finds, keeping TUN, routes and the kill switch (`Request::Reconnect`). On failure
    /// the tunnel stays stalled and the helper's message is the error.
    async fn reconnect_tun(&mut self, server: &veil_config::ServerConfig) -> Result<()> {
        let req = veil_helper::Request::Reconnect { server: Box::new(server.clone()) };
        let answer = tokio::task::spawn_blocking(move || helper_answer(veil_helper::call(&req)))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r);
        match answer {
            Ok(veil_helper::Response::Reconnected { endpoints, cached, .. }) => {
                tracing::info!("reconnected: dialling {}", endpoints.join(", "));
                self.stalled = false;
                self.last_error = None;
                self.notice = cached.then(|| cached_notice(&endpoints));
                Ok(())
            }
            Ok(other) => {
                let e = anyhow::anyhow!("unexpected answer from the helper: {other:?}");
                self.last_error = Some(format!("{e:#}"));
                Err(e)
            }
            Err(e) => {
                self.last_error = Some(format!("{e:#}"));
                Err(e)
            }
        }
    }

    /// Active (non-standby) helper TUN session token to watch without holding the core lock.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub fn tun_token(&self) -> Option<u64> {
        (!self.standby && matches!(self.conn, Some(Conn::Tun))).then_some(self.tun_epoch)
    }

    /// The helper stopped or lost the active TUN session that `token` names: tear down the
    /// local state and, if the kill switch is on, bring standby back up.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    pub async fn tun_lost(&mut self, token: u64) -> bool {
        if self.tun_token() != Some(token) {
            return false;
        }
        tracing::error!("the TUN helper stopped while connected: dropping the session");
        // Do not call disconnect(): it sends Stop, and Stop lifts the kill switch rules. The
        // helper has already stopped its TUN, and the rules must stay until standby takes over.
        self.drop_tun_locally();
        if self.standby_allowed() {
            self.start_in_standby().await;
            if self.standby {
                self.last_error = Some(
                    "The TUN tunnel stopped unexpectedly. Kill switch kept VPN traffic blocked; connect again.".into(),
                );
            } else {
                // start_in_standby has said why the block is not confirmed; the retry goes on.
                self.prefix_last_error("The TUN tunnel stopped unexpectedly.");
            }
        } else {
            // Lift path L4: only with the kill switch off. The rules must go, or nothing could
            // reach the network.
            lift_kill_switch().await;
            self.last_error = Some("The TUN tunnel stopped unexpectedly and Veil disconnected. Connect again.".into());
        }
        true
    }

    /// What `traffic()` needs, taken under the lock so the query runs without it.
    pub fn traffic_source(&self) -> TrafficSource {
        let seconds = self.connected_at.map_or(0, |t| t.elapsed().as_secs());
        if self.standby {
            return TrafficSource::None;
        }
        match &self.conn {
            Some(Conn::Proxy { engine, .. }) => TrafficSource::Proxy(engine.stats().clone(), seconds),
            Some(Conn::Tun) => TrafficSource::Tun(seconds),
            None => TrafficSource::None,
        }
    }

    /// Measures one network round trip to every server, over the physical
    /// interface so that a running VPN (ours in TUN mode, or another one)
    /// neither fakes TCP handshakes nor detours UDP through its tunnel.
    pub async fn ping_all(&mut self) -> Result<()> {
        let targets = self.state.profiles.iter().map(|p| (p.id, p.server.clone())).collect();
        let results = measure(targets, self.state.selected).await?;
        self.set_latencies(results);
        self.save()
    }

    /// The servers among `ids` to measure with [`measure`], without holding the lock.
    pub fn ping_targets(&self, ids: &[Uuid]) -> Vec<(Uuid, veil_config::ServerConfig)> {
        self.state.profiles.iter().filter(|p| ids.contains(&p.id)).map(|p| (p.id, p.server.clone())).collect()
    }

    /// The selected profile (the connected one while a tunnel runs), for [`measure`].
    pub fn selected_id(&self) -> Option<Uuid> {
        self.state.selected
    }

    /// Stores what [`measure`] found (in memory; saved with the next change of settings).
    pub fn set_latencies(&mut self, results: Vec<(Uuid, Option<Duration>)>) {
        for (id, rtt) in results {
            if let Some(p) = self.state.profiles.iter_mut().find(|p| p.id == id) {
                // At least 1 ms: 0 is reserved for "unreachable".
                p.latency_ms = Some(rtt.map_or(0, |d| (d.as_millis() as u32).max(1)));
            }
        }
    }
}

/// One round trip to each server, all at once (`None`: no answer).
///
/// While the kill switch holds (the helper's `block` is not "off"), this process may not resolve
/// names: pf lets only root reach DNS. So only the `selected` server is measured, through the
/// addresses the helper lets through; the others are skipped and keep their last value.
pub async fn measure(
    targets: Vec<(Uuid, veil_config::ServerConfig)>,
    selected: Option<Uuid>,
) -> Result<Vec<(Uuid, Option<Duration>)>> {
    let status = tokio::task::spawn_blocking(veil_helper::status).await?.ok();
    let guarded = status.as_ref().and_then(|s| s.block.as_deref()).is_some_and(|b| b != "off");
    let fixed: Vec<std::net::SocketAddr> = status
        .map(|s| s.endpoints.iter().filter_map(|e| e.parse().ok()).collect())
        .unwrap_or_default();
    let pin = tokio::task::spawn_blocking(|| veil_engine::tun::physical_bypass().map(|(_, b)| b))
        .await?
        .ok();
    let mut set = tokio::task::JoinSet::new();
    for (id, server) in targets {
        let known = if guarded {
            if Some(id) != selected || fixed.is_empty() {
                continue;
            }
            Some(fixed.clone())
        } else {
            None
        };
        let pin = pin.clone();
        set.spawn(async move { (id, ping(&server, pin, known).await) });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(found) = r {
            out.push(found);
        }
    }
    Ok(out)
}

/// One round trip to a server: the TCP handshake, or for Hysteria (UDP only)
/// the QUIC-measured RTT of an authenticated connection. DNS time is excluded.
/// `known`: the server's addresses from the helper, used instead of a DNS lookup (see [`measure`]).
async fn ping(
    server: &veil_config::ServerConfig,
    pin: Option<veil_proto::dial::Bypass>,
    known: Option<Vec<std::net::SocketAddr>>,
) -> Option<Duration> {
    // A server on this Mac is unreachable through the physical interface.
    let local = server.address.eq_ignore_ascii_case("localhost")
        || server.address.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    let pin = if local { None } else { pin };
    if let veil_config::Protocol::Hysteria2 { .. } = server.protocol {
        let mut client = veil_proto::hysteria::HysteriaClient::new(server).ok()?;
        if let Some(pin) = pin.clone() {
            client = client.pinned(pin);
        }
        if let Some(addrs) = known.clone() {
            client = client.with_fixed(addrs);
        }
        return tokio::time::timeout(Duration::from_secs(5), client.probe()).await.ok()?.ok();
    }
    let ips = match known {
        Some(addrs) => addrs,
        None => {
            let addr = veil_proto::Address::from_host(&server.address, server.port);
            veil_proto::dial::resolve_with(&addr, pin.as_ref()).await.ok()?
        }
    };
    let target = veil_proto::Address::Socket(*ips.first()?);
    let start = Instant::now();
    let connect = veil_proto::dial::tcp_connect_with(&target, pin.as_ref());
    tokio::time::timeout(Duration::from_secs(3), connect).await.ok()?.ok()?;
    Some(start.elapsed())
}

fn skipped_note(skipped: usize) -> String {
    if skipped == 0 {
        String::new()
    } else {
        format!(" ({skipped} more use protocols Veil does not support yet)")
    }
}

/// A connection is being set up (`Core::connect` runs): an update does not start then.
pub static CONNECTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Raises [`CONNECTING`] for as long as it lives (errors and early returns included).
struct ConnectingFlag;

impl ConnectingFlag {
    fn raise() -> Self {
        CONNECTING.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for ConnectingFlag {
    fn drop(&mut self) {
        CONNECTING.store(false, Ordering::SeqCst);
    }
}

pub const TUN_AVAILABLE: bool = cfg!(any(target_os = "macos", target_os = "linux", windows));

/// Hiding the Dock icon (activation policy "accessory") exists on macOS only.
pub const DOCK_ICON_AVAILABLE: bool = cfg!(target_os = "macos");

/// Standby (kill switch) needs the TUN in the privileged helper: macOS and Linux.
pub const STANDBY_AVAILABLE: bool = cfg!(any(target_os = "macos", target_os = "linux"));

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
const STANDBY_LOST_MSG: &str = "Standby ended: the TUN helper stopped. Rule sites are no longer blocked.";

/// Start of the message for a kill switch block that the helper has not confirmed (macOS and Linux).
#[cfg_attr(windows, allow(dead_code))]
const BLOCK_UNCONFIRMED: &str = "The kill switch is on, but Veil has not confirmed that traffic is blocked";

/// The helper lost its standby, but the kill switch rules are still in the packet filter.
const KILL_SWITCH_HOLDS_MSG: &str = "The VPN connection stopped. The kill switch keeps traffic blocked: connect again, or turn the kill switch off to restore the network.";

/// How often the app asks the helper whether the standby still holds.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub const STANDBY_CHECK_EVERY: Duration = Duration::from_secs(3);

/// Failed helper queries in a row after which the standby counts as lost.
const STANDBY_MAX_FAILURES: u32 = 2;

/// The answer to one `Status` query while on standby.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandbyReply {
    /// The helper answered. `stalled`: the VPN does not answer (see `Core::note_health`);
    /// `cached`: the server is dialled at a last known address, not a fresh resolution.
    Status { running: bool, standby: bool, stalled: bool, cached: bool },
    /// No answer: not reachable, an error, a timeout.
    Failed,
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandbyVerdict {
    Holds,
    Lost,
}

/// The standby watch, free of I/O: from one reply and the failures in a row before it,
/// the verdict and the new count. A plain answer that the session is gone ends the
/// standby at once; a single failed query does not, two in a row do.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn standby_check(reply: StandbyReply, failures: u32) -> (StandbyVerdict, u32) {
    match reply {
        StandbyReply::Status { running: true, standby: true, .. } => (StandbyVerdict::Holds, 0),
        StandbyReply::Status { .. } => (StandbyVerdict::Lost, 0),
        StandbyReply::Failed => {
            let failures = failures.saturating_add(1);
            let verdict = if failures >= STANDBY_MAX_FAILURES { StandbyVerdict::Lost } else { StandbyVerdict::Holds };
            (verdict, failures)
        }
    }
}

/// The active TUN watch, free of I/O: same rules as [`standby_check`], expecting a running
/// non-standby session.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn tun_check(reply: StandbyReply, failures: u32) -> (StandbyVerdict, u32) {
    match reply {
        // A stall is not "lost": the session still runs and the helper still holds it.
        StandbyReply::Status { running: true, standby: false, .. } => (StandbyVerdict::Holds, 0),
        StandbyReply::Status { .. } => (StandbyVerdict::Lost, 0),
        StandbyReply::Failed => {
            let failures = failures.saturating_add(1);
            let verdict = if failures >= STANDBY_MAX_FAILURES { StandbyVerdict::Lost } else { StandbyVerdict::Holds };
            (verdict, failures)
        }
    }
}

/// An `Error` answer of the helper as an error.
fn helper_ok(resp: veil_helper::Response) -> Result<()> {
    match resp {
        veil_helper::Response::Error { message } => bail!("{message}"),
        _ => Ok(()),
    }
}

/// Windows: the helper service (install, current-check) and the wintun.dll check.
#[cfg(windows)]
mod win {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::null_mut;
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    /// The installed helper must be the one this app ships. When it is missing, not running or
    /// not that build, the installer runs elevated (one administrator prompt) for this user. A
    /// declined prompt is an error: the caller starts nothing.
    pub fn ensure_helper(shipped: &Path) -> Result<()> {
        if veil_helper::is_current(shipped) {
            return Ok(());
        }
        let sid = current_user_sid()?;
        let args = super::install_args(&sid).context("the user's SID has an unexpected form")?;
        tracing::info!("installing the helper from {}", shipped.display());
        run_installer(shipped, &args)?;
        // The service starts a moment after the installer exits: give it a few seconds to answer.
        let running = (0..10).any(|_| {
            if veil_helper::is_current(shipped) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(500));
            false
        });
        if running {
            Ok(())
        } else {
            bail!("The Veil helper is not running: it did not start after it was installed. Connect again to retry.")
        }
    }

    /// Runs `shipped` with `args` through the UAC prompt (`runas`), hidden, and waits for it to
    /// exit. A declined prompt, and an installer that fails, are errors.
    fn run_installer(shipped: &Path, args: &str) -> Result<()> {
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(std::iter::once(0)).collect::<Vec<u16>>();
        let verb = wide(std::ffi::OsStr::new("runas"));
        let file = wide(shipped.as_os_str());
        let params = wide(std::ffi::OsStr::new(args));
        // The installer starts in the folder it lives in, like the elevated copies of the app.
        let dir = shipped.parent().map(|d| wide(d.as_os_str()));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.lpDirectory = dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());
        info.nShow = SW_HIDE;
        // The UAC prompt blocks until answered: the caller keeps this off the async workers.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_CANCELLED {
                bail!(
                    "The Veil helper is not running. Administrator permission was declined, so it was not installed; \
                     TUN mode cannot start without it. Connect again and approve the prompt to install and start it."
                );
            }
            bail!("could not start the Veil helper installer (error {code})");
        }
        let process = info.hProcess;
        if process.is_null() {
            bail!("could not start the Veil helper installer");
        }
        let mut code = 0u32;
        let exited = unsafe {
            WaitForSingleObject(process, INFINITE);
            GetExitCodeProcess(process, &mut code)
        };
        unsafe { CloseHandle(process) };
        if exited == 0 {
            bail!("could not read the result of the Veil helper installer");
        }
        if code != 0 {
            bail!("the Veil helper installer failed (exit code {code})");
        }
        Ok(())
    }

    /// The SID of the user this process runs as, in its text form (`S-1-5-21-…`).
    pub fn current_user_sid() -> Result<String> {
        let mut token: HANDLE = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            bail!("cannot read this process's token (error {})", unsafe { GetLastError() });
        }
        let sid = user_sid_text(token);
        unsafe { CloseHandle(token) };
        sid
    }

    /// The `TokenUser` of `token` as SID text.
    fn user_sid_text(token: HANDLE) -> Result<String> {
        let mut needed = 0u32;
        // The first call only reports the size (it fails with "insufficient buffer" by design).
        unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
        if needed == 0 {
            bail!("cannot size the process token (error {})", unsafe { GetLastError() });
        }
        // u64 storage: TOKEN_USER needs pointer alignment.
        let size = needed;
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        if unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut needed) } == 0 {
            bail!("cannot read the process token (error {})", unsafe { GetLastError() });
        }
        let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
        let mut text: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
            bail!("cannot convert the user's SID (error {})", unsafe { GetLastError() });
        }
        let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
        let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe { LocalFree(text.cast()) };
        Ok(sid)
    }

    /// Starts an elevated copy of this exe that only removes what a dead TUN session
    /// left behind (`--tun-cleanup`) and exits. Blocks until the UAC prompt is answered.
    pub fn run_elevated_cleanup() -> Result<()> {
        match run_as_admin(super::TUN_CLEANUP_ARG)? {
            c if c > 32 => Ok(()),
            5 => bail!("Administrator permission was declined; the leftover DNS rule is still there"),
            c => bail!("could not start the cleanup as administrator (error {c})"),
        }
    }

    /// `ShellExecuteW` with the `runas` verb on this exe; returns its result code.
    fn run_as_admin(args: &str) -> Result<isize> {
        let exe = std::env::current_exe().context("cannot find Veil.exe")?;
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(std::iter::once(0)).collect::<Vec<u16>>();
        let verb = wide(std::ffi::OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let args = wide(std::ffi::OsStr::new(args));
        // An elevated start would otherwise use System32 as the working directory.
        let dir = exe.parent().map(|d| wide(d.as_os_str()));
        let dir_ptr = dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());
        let code = unsafe {
            ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), args.as_ptr(), dir_ptr, SW_SHOWNORMAL)
        } as isize;
        Ok(code)
    }

    /// tun-rs loads wintun.dll from the folder of the exe.
    pub fn check_wintun() -> Result<()> {
        let exe = std::env::current_exe()?;
        if exe.parent().is_some_and(|d| d.join("wintun.dll").is_file()) {
            Ok(())
        } else {
            bail!("wintun.dll not found next to Veil.exe ({}); reinstall Veil", exe.display())
        }
    }
}

/// The arguments of the elevated helper installer for the user with `sid`: `--install --sid <SID>`.
/// None unless `sid` is a well-formed SID text (`S-1-` and digit groups), so no other text reaches
/// the command line of the elevated process.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn install_args(sid: &str) -> Option<String> {
    let rest = sid.strip_prefix("S-1-")?;
    let well_formed = rest.split('-').all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()));
    well_formed.then(|| format!("--install --sid {sid}"))
}

/// Command-line flag of the elevated copy: connect in TUN mode as soon as the UI is up.
pub const CONNECT_TUN_ARG: &str = "--connect-tun";

/// Command-line flag: remove what a dead TUN session left in the system, then exit.
/// Used for the elevated copy started when the normal one lacks the rights.
pub const TUN_CLEANUP_ARG: &str = "--tun-cleanup";

/// Shown when leftovers of a TUN session could not be removed: for lack of administrator
/// rights (`needs_admin`) or for another reason.
fn tun_leftover_msg(needs_admin: bool) -> &'static str {
    if needs_admin {
        "A DNS rule left by an earlier TUN session is still in Windows and can break name resolution. \
         Approve the administrator prompt to remove it, or run veil-rescue.ps1 from the Veil folder, then restart Veil."
    } else {
        "Settings left by an earlier TUN session could not be removed and can break name resolution. \
         Run veil-rescue.ps1 from the Veil folder (it writes a report to veil-rescue.txt), then restart Veil."
    }
}

/// Whether the command line (without the program name) asks for `--tun-cleanup`.
pub fn wants_tun_cleanup<I: IntoIterator<Item = String>>(args: I) -> bool {
    args.into_iter().any(|a| a == TUN_CLEANUP_ARG)
}

/// The pid given with `--after-pid=N` (an older elevated copy waits for that process to exit), if any.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn after_pid<I: IntoIterator<Item = String>>(args: I) -> Option<u32> {
    args.into_iter().find_map(|a| a.strip_prefix("--after-pid=")?.parse().ok())
}

/// Whether the command line (without the program name) asks for `--connect-tun`.
pub fn wants_connect_tun<I: IntoIterator<Item = String>>(args: I) -> bool {
    args.into_iter().any(|a| a == CONNECT_TUN_ARG)
}

/// Command-line flag of the autostart entry: start in the menu bar / tray, without a window.
pub const HIDDEN_ARG: &str = "--hidden";

/// Whether the command line (without the program name) asks for `--hidden`.
pub fn wants_hidden<I: IntoIterator<Item = String>>(args: I) -> bool {
    args.into_iter().any(|a| a == HIDDEN_ARG)
}

/// Whether "Connect when Veil opens" is on.
impl Core {
    pub fn auto_connect_enabled(&self) -> bool {
        self.state.settings.auto_connect
    }
}

/// Lifts the helper's kill switch rules by sending `Stop`, which also tears down a TUN if one
/// runs. Failures are logged, not shown. Every call site is a lift path, and its condition:
/// - L1 `set_kill_switch(false)` with nothing connected: the user turned the kill switch off;
/// - Q `quit` with the kill switch enforced, "keep block on quit" off and nothing connected: an
///   explicit quit;
/// - L4 `tun_lost` with the kill switch off: no standby wanted any more.
///
/// Nothing else sends `Stop` (see `disconnect`). The update path never lifts (path R), and neither
/// does "keep block on quit" (`Release`, see `quit`) or the boot block settings (`Persist`).
#[cfg(not(windows))]
async fn lift_kill_switch() {
    match tokio::task::spawn_blocking(|| veil_helper::call(&veil_helper::Request::Stop)).await {
        Ok(Err(e)) => tracing::warn!("lifting the kill switch: {e:#}"),
        Err(e) => tracing::warn!("lifting the kill switch: {e}"),
        Ok(Ok(_)) => {}
    }
}

#[cfg(windows)]
async fn lift_kill_switch() {}

/// The helper ships next to the app binary (Contents/MacOS in the bundle; beside Veil.exe on Windows).
fn helper_binary() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().context("no exe dir")?;
    for candidate in [
        dir.join(format!("veil-helper{}", std::env::consts::EXE_SUFFIX)),
        // Dev-only fallback: never run a binary found via a relative path as root in release builds.
        #[cfg(debug_assertions)]
        dir.join(format!("../../target/release/veil-helper{}", std::env::consts::EXE_SUFFIX)),
    ] {
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    bail!("veil-helper not found next to {}", exe.display())
}

/// The kill switch options (boot block, keep block on quit, GitHub exception) use the helper's
/// packet filter rules and requests: pf on macOS, nftables on Linux.
const BOOT_BLOCK_AVAILABLE: bool = cfg!(any(target_os = "macos", target_os = "linux"));

/// The helper's answer as a result. An `Error` answer is shown as the helper's text; an older
/// helper that does not know a request gets the "reinstall" advice (`error_text`). Nothing falls
/// back to `Stop` because of it.
fn helper_answer(call: Result<veil_helper::Response>) -> Result<veil_helper::Response> {
    match call? {
        veil_helper::Response::Error { message } => bail!("{}", veil_helper::error_text(&message)),
        other => Ok(other),
    }
}

/// Keeps the block when Veil quits: the helper stops the tunnel and holds the rules (`Release`,
/// which never flushes). Only `quit`, with "keep block on quit" on.
async fn release_kill_switch() -> Result<()> {
    tokio::task::spawn_blocking(|| helper_answer(veil_helper::call(&veil_helper::Request::Release)).map(drop)).await?
}

/// Arms (`armed`, with the server whose addresses the boot block caches) or disarms the helper's
/// boot block. Arming names the app bundle, which the helper checks at boot.
///
/// The cache path is not sent: the helper picks the platform's path (`killswitch.json` under its
/// own state folder on each OS), so this request is the same on macOS and Linux.
async fn persist_boot_block(armed: bool, server: Option<veil_config::ServerConfig>) -> Result<()> {
    let bundle = if armed { Some(app_bundle()?) } else { None };
    tokio::task::spawn_blocking(move || {
        let req = veil_helper::Request::Persist { armed, server: server.map(Box::new), bundle };
        helper_answer(veil_helper::call(&req)).map(drop)
    })
    .await?
}

/// Sets the helper's GitHub exception. The flag lives in the helper's memory, so the app sends
/// it at every start.
async fn send_github_direct(on: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || helper_answer(veil_helper::call(&veil_helper::Request::GithubDirect { on })).map(drop))
        .await?
}

/// Installs the helper when it is missing or not the one this app ships. Asks for the
/// administrator password, as connecting in TUN mode does.
#[cfg(not(windows))]
async fn ensure_helper() -> Result<()> {
    let helper = helper_binary()?;
    let shipped = helper.clone();
    if !tokio::task::spawn_blocking(move || veil_helper::is_current(&shipped)).await? {
        tracing::info!("installing helper from {}", helper.display());
        tokio::task::spawn_blocking(move || veil_helper::install(&helper))
            .await?
            .context("could not install the helper")?;
    }
    Ok(())
}

#[cfg(windows)]
async fn ensure_helper() -> Result<()> {
    bail!("the kill switch helper does not exist on Windows")
}

/// Updates direct: the helper downloads `url` into its update folder as `name` (it checks the URL
/// itself: https, and one of the three GitHub hosts) and the bytes are read here. The GitHub
/// exception is set first, because the download needs it. Blocking: call it off the async
/// workers. The caller checks the update's signature.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn fetch_github(url: &str, name: &str) -> Result<Vec<u8>> {
    helper_answer(veil_helper::call(&veil_helper::Request::GithubDirect { on: true }))?;
    let req = veil_helper::Request::FetchGithub { url: url.to_string(), name: name.to_string() };
    match helper_answer(veil_helper::call(&req))? {
        veil_helper::Response::Fetched { path, bytes } => {
            let data = std::fs::read(&path).with_context(|| format!("cannot read the download the helper saved ({path})"))?;
            if data.len() as u64 != bytes {
                bail!("the download the helper saved is incomplete ({} of {bytes} bytes)", data.len());
            }
            Ok(data)
        }
        other => bail!("unexpected answer from the helper: {other:?}"),
    }
}

/// The app bundle (`Veil.app`) that `exe` runs from: `<bundle>/Contents/MacOS/<exe>`. None for a
/// copy outside a bundle, and for one that macOS runs from a randomized read-only location (App
/// Translocation): its path would not exist at boot.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn bundle_of(exe: &Path) -> Option<&Path> {
    if exe.components().any(|c| c.as_os_str() == "AppTranslocation") {
        return None;
    }
    let macos = exe.parent().filter(|p| p.file_name().is_some_and(|n| n == "MacOS"))?;
    let contents = macos.parent().filter(|p| p.file_name().is_some_and(|n| n == "Contents"))?;
    contents.parent().filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
}

/// The bundle path of this copy, for the boot block (macOS: the `.app` bundle).
#[cfg(not(target_os = "linux"))]
fn app_bundle() -> Result<String> {
    let exe = std::env::current_exe().context("cannot find Veil's own path")?;
    let bundle = bundle_of(&exe).context(
        "Block after reboot needs Veil in the Applications folder: move Veil there, open it from there and try again",
    )?;
    bundle.to_str().map(str::to_string).context("the app bundle path is not valid text")
}

/// The app path of this copy, for the boot block (Linux).
#[cfg(target_os = "linux")]
fn app_bundle() -> Result<String> {
    let exe = std::env::current_exe().context("cannot find Veil's own path")?;
    let appimage = std::env::var("APPIMAGE").ok();
    linux_app_path(appimage.as_deref(), &exe)
}

/// Linux: the path the boot block names. `$APPIMAGE` is the AppImage file itself, set by its
/// runtime, and is used when it is set; otherwise the running binary. The AppImage's own mount
/// (`/tmp/.mount_*`) is gone after every boot, so a path under it is refused, never sent.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_app_path(appimage: Option<&str>, exe: &Path) -> Result<String> {
    let path = appimage.filter(|p| !p.is_empty()).map(Path::new).unwrap_or(exe);
    let text = path.to_str().context("the app path is not valid text")?;
    if text.starts_with("/tmp/.mount_") {
        bail!(
            "Block after reboot needs Veil run from its AppImage file or an installed copy: open the AppImage itself and try again"
        );
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod kill_switch_option_tests {
    use std::path::Path;

    use super::{bundle_of, helper_answer, linux_app_path};

    #[test]
    fn helper_error_answers_become_errors_with_the_helper_text() {
        use veil_helper::{Response, error_text};
        let ok = helper_answer(Ok(Response::Ok));
        assert!(matches!(ok, Ok(Response::Ok)));
        // An older helper that does not know the request: the reinstall advice, never a silent Stop.
        let old = format!("{} unknown variant `release`", veil_helper::BAD_REQUEST);
        let err = helper_answer(Ok(Response::Error { message: old.clone() })).unwrap_err().to_string();
        assert_eq!(err, error_text(&old));
        assert!(err.contains("different version of Veil"), "{err}");
        assert!(helper_answer(Ok(Response::Error { message: "not running".into() })).is_err());
        assert!(helper_answer(Err(anyhow::anyhow!("no socket"))).is_err());
    }

    #[test]
    fn boot_block_names_only_an_app_bundle() {
        assert_eq!(
            bundle_of(Path::new("/Applications/Veil.app/Contents/MacOS/veil-app")),
            Some(Path::new("/Applications/Veil.app"))
        );
        assert_eq!(bundle_of(Path::new("/Users/me/target/release/veil-app")), None);
        assert_eq!(bundle_of(Path::new("/x/Veil/Contents/MacOS/veil-app")), None);
        let translocated = Path::new("/private/var/folders/x/T/AppTranslocation/ABC/d/Veil.app/Contents/MacOS/veil-app");
        assert_eq!(bundle_of(translocated), None);
    }

    #[test]
    fn linux_boot_block_names_the_appimage_file_never_its_mount() {
        let exe = Path::new("/usr/bin/veil-app");
        // The AppImage runtime sets APPIMAGE to the file; the mounted copy is never named.
        assert_eq!(
            linux_app_path(
                Some("/home/me/Apps/Veil.AppImage"),
                Path::new("/tmp/.mount_VeilAbC/usr/bin/veil-app"),
            )
            .unwrap(),
            "/home/me/Apps/Veil.AppImage"
        );
        // Not an AppImage: the running binary.
        assert_eq!(linux_app_path(None, exe).unwrap(), "/usr/bin/veil-app");
        assert_eq!(linux_app_path(Some(""), exe).unwrap(), "/usr/bin/veil-app");
        // Run from a mount with no APPIMAGE: refused, so no path that is gone at boot is sent.
        assert!(linux_app_path(None, Path::new("/tmp/.mount_VeilAbC/usr/bin/veil-app")).is_err());
        assert!(linux_app_path(Some("/tmp/.mount_VeilAbC/Veil.AppImage"), exe).is_err());
    }

    #[test]
    fn block_after_reboot_keeps_login_start_on() {
        use veil_config::store::Store;
        let dir = std::env::temp_dir().join(format!("veil-boot-block-{}", uuid::Uuid::new_v4()));
        let mut core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
        core.state.settings.block_after_reboot = true;
        // Refused before anything is changed: the login item and the setting stay as they are.
        assert!(core.set_launch_at_login(false).is_err());
        assert!(!core.state.settings.launch_at_login);
        let snap = serde_json::to_value(core.snapshot()).unwrap();
        assert_eq!(snap["launch_at_login"], true);
        assert_eq!(snap["block_after_reboot"], true);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod standby_tests {
    /// Helper answers as the watch sees them; `stalled` and `cached` play no part in standby.
    fn status(running: bool, standby: bool) -> super::StandbyReply {
        super::StandbyReply::Status { running, standby, stalled: false, cached: false }
    }

    #[test]
    fn standby_holds_while_the_helper_says_so() {
        use super::{StandbyReply as R, StandbyVerdict as V, standby_check};
        let ok = status(true, true);
        assert_eq!(standby_check(ok, 0), (V::Holds, 0));
        // A good answer clears an earlier failure.
        assert_eq!(standby_check(ok, 1), (V::Holds, 0));
        assert_eq!(
            standby_check(R::Status { running: true, standby: true, stalled: true, cached: true }, 0),
            (V::Holds, 0)
        );
    }

    #[test]
    fn standby_ends_on_a_plain_answer_that_it_is_gone() {
        use super::{StandbyVerdict as V, standby_check};
        // Helper restarted or its TUN loop died: not running.
        assert_eq!(standby_check(status(false, false), 0), (V::Lost, 0));
        assert_eq!(standby_check(status(false, true), 0), (V::Lost, 0));
        // Running, but letting VPN traffic through: not the standby the UI shows.
        assert_eq!(standby_check(status(true, false), 0), (V::Lost, 0));
    }

    #[test]
    fn standby_survives_one_failed_query_but_not_two() {
        use super::{StandbyReply as R, StandbyVerdict as V, standby_check};
        let (v, n) = standby_check(R::Failed, 0);
        assert_eq!((v, n), (V::Holds, 1));
        assert_eq!(standby_check(R::Failed, n), (V::Lost, 2));
        // Failure, answer, failure: never two in a row.
        let (_, n) = standby_check(R::Failed, 0);
        let (_, n) = standby_check(status(true, true), n);
        assert_eq!(standby_check(R::Failed, n), (V::Holds, 1));
        assert_eq!(standby_check(R::Failed, u32::MAX), (V::Lost, u32::MAX));
    }

    /// A stalled active TUN is still held by the helper: the watch does not call it lost.
    #[test]
    fn a_stall_is_not_a_lost_tun() {
        use super::{StandbyReply as R, StandbyVerdict as V, tun_check};
        let stalled = |running, cached| R::Status { running, standby: false, stalled: true, cached };
        assert_eq!(tun_check(stalled(true, false), 0), (V::Holds, 0));
        assert_eq!(tun_check(stalled(true, true), 0), (V::Holds, 0));
        assert_eq!(tun_check(stalled(false, false), 0), (V::Lost, 0));
    }

    /// The stall belongs to one active TUN session: a report for another session changes nothing,
    /// and the snapshot shows the stall and its note.
    #[test]
    fn stall_is_per_session_and_shown() {
        use crate::plan::Session;
        use veil_config::store::Store;
        let dir = std::env::temp_dir().join(format!("veil-stall-{}", uuid::Uuid::new_v4()));
        let mut core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
        core.conn = Some(super::Conn::Tun);
        core.tun_epoch = 1;
        let token = core.tun_token().unwrap();
        assert!(core.note_health(token, true, Some("a note".into())));
        assert_eq!(core.session(), Session::Stalled);
        let snap = serde_json::to_value(core.snapshot()).unwrap();
        assert_eq!((snap["connected"].as_bool(), snap["stalled"].as_bool()), (Some(true), Some(true)));
        assert_eq!(snap["notice"], "a note");
        // A report for another session changes nothing.
        assert!(!core.note_health(token + 1, false, None));
        assert!(core.stalled);
        // On standby a stall does not apply: the session is standby.
        core.standby = true;
        assert_eq!(core.session(), Session::Standby);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A check that saw an old standby must not end a new one, nor a session not on standby.
    #[tokio::test]
    async fn standby_lost_needs_the_current_standby() {
        use veil_config::store::Store;
        let dir = std::env::temp_dir().join(format!("veil-standby-lost-{}", uuid::Uuid::new_v4()));
        let mut core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
        assert_eq!(core.standby_token(), None);
        assert!(!core.standby_lost(0).await);
        assert!(core.last_error().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Old configs with a geo preset (or any unknown name) start as "global".
    #[test]
    fn unknown_routing_preset_falls_back_to_global() {
        use veil_config::store::Store;
        for old in ["ru-direct", "proxy-all", "no-such-mode"] {
            let dir = std::env::temp_dir().join(format!("veil-preset-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let json = format!(
                r#"{{"settings":{{"mixed_port":2080,"mode":"proxy","set_system_proxy":true,"routing_preset":"{old}"}}}}"#
            );
            std::fs::write(dir.join("state.json"), json).unwrap();
            let core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
            assert_eq!(core.state.settings.routing_preset, "global", "{old}");
            let snap = serde_json::to_value(core.snapshot()).unwrap();
            assert_eq!(snap["preset"], "global");
            assert_eq!(snap["presets"].as_array().unwrap().len(), 2);
            // The fix is saved, so the next start (and the CLI) sees "global" too.
            let reloaded = Store::open(&dir).unwrap().load().unwrap();
            assert_eq!(reloaded.settings.routing_preset, "global");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Geo rules without the user's own geo files: a clear error, nothing saved.
    #[tokio::test]
    async fn geo_rules_need_user_files() {
        use veil_config::store::Store;
        use veil_config::{RouteAction, RoutingRule};
        let dir = std::env::temp_dir().join(format!("veil-geo-rules-{}", uuid::Uuid::new_v4()));
        let mut core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
        let err = core.set_rules(vec![RoutingRule::domains(RouteAction::Direct, &["geosite:example"])]).await.unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("geosite.dat not found"), "{err}");
        assert!(err.contains(&format!("put geoip.dat and geosite.dat into {}", dir.display())), "{err}");
        assert!(core.rules().is_empty(), "rejected rules must not be saved");
        // geoip:private is built in, CIDR rules need no files.
        core.set_rules(vec![RoutingRule::ips(RouteAction::Direct, &["geoip:private", "10.0.0.0/8"])]).await.unwrap();
        assert_eq!(core.rules().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The whole decision through `Core`: which sessions may go on standby.
    #[test]
    fn standby_allowed_needs_kill_switch_and_tun() {
        use crate::plan::Session;
        use veil_config::store::{ConnectionMode, Store};
        let dir = std::env::temp_dir().join(format!("veil-standby-{}", uuid::Uuid::new_v4()));
        let mut core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
        assert!(!core.state.settings.kill_switch, "off by default");
        assert!(!core.standby_allowed());
        core.state.settings.mode = ConnectionMode::Tun;
        assert!(!core.standby_allowed());
        core.state.settings.kill_switch = true;
        assert_eq!(core.standby_allowed(), super::STANDBY_AVAILABLE);
        core.state.settings.mode = ConnectionMode::Proxy;
        assert!(!core.standby_allowed());
        // Nothing runs: not connected, not on standby, and the UI says so.
        assert_eq!(core.session(), Session::Off);
        let snap = serde_json::to_value(core.snapshot()).unwrap();
        assert_eq!(snap["connected"], false);
        assert_eq!(snap["standby"], false);
        assert_eq!(snap["kill_switch"], true);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The background retry runs only while the kill switch is on in TUN mode and nothing is connected.
    #[test]
    fn block_missing_only_with_the_kill_switch_in_tun_mode() {
        use veil_config::store::{ConnectionMode, Store};
        let dir = std::env::temp_dir().join(format!("veil-block-missing-{}", uuid::Uuid::new_v4()));
        let mut core = super::Core::open_store(Store::open(&dir).unwrap()).unwrap();
        core.state.settings.mode = ConnectionMode::Proxy;
        assert!(!core.block_missing(), "kill switch off");
        core.state.settings.kill_switch = true;
        assert!(!core.block_missing(), "kill switch on, but not TUN mode");
        core.state.settings.mode = ConnectionMode::Tun;
        assert_eq!(core.block_missing(), super::STANDBY_AVAILABLE);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod arg_tests {
    use super::{after_pid, install_args, wants_connect_tun, wants_tun_cleanup};

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn tun_cleanup_flag() {
        assert!(wants_tun_cleanup(args(&["--tun-cleanup"])));
        assert!(!wants_tun_cleanup(args(&[])));
        assert!(!wants_tun_cleanup(args(&["--connect-tun", "tun-cleanup", "--tun-cleanup=1"])));
    }

    #[test]
    fn connect_tun_flag() {
        assert!(wants_connect_tun(args(&["--connect-tun"])));
        assert!(wants_connect_tun(args(&["--x", "--connect-tun"])));
        assert!(!wants_connect_tun(args(&[])));
        assert!(!wants_connect_tun(args(&["--connect-tunnel", "connect-tun"])));
    }

    #[test]
    fn after_pid_flag() {
        assert_eq!(after_pid(args(&["--connect-tun", "--after-pid=1234"])), Some(1234));
        assert_eq!(after_pid(args(&["--after-pid=x"])), None);
        assert_eq!(after_pid(args(&["--after-pid"])), None);
        assert_eq!(after_pid(args(&[])), None);
    }

    #[test]
    fn installer_arguments_take_only_a_sid_text() {
        assert_eq!(
            install_args("S-1-5-21-1000-2000-3000-1001").as_deref(),
            Some("--install --sid S-1-5-21-1000-2000-3000-1001")
        );
        assert_eq!(install_args("S-1-5-18").as_deref(), Some("--install --sid S-1-5-18"));
        let bad = ["", "S-1-", "s-1-5-18", "S-1-5-21-x", "S-1-5-18 --uninstall", "S-1-5-18\"", "S-1-5--18", "S-1-5-18-"];
        for text in bad {
            assert_eq!(install_args(text), None, "{text:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    //! Drives the same calls the UI buttons make, against a real Xray server.

    use std::process::{Command, Stdio};

    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[tokio::test]
    async fn ui_flow() {
        if Command::new("xray").arg("version").stdout(Stdio::null()).status().is_err() {
            eprintln!("xray not found, skipping");
            return;
        }
        let dir = std::env::temp_dir().join(format!("veil-app-{}", Uuid::new_v4()));
        let server_port = free_port();
        let config = serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": server_port, "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"}}],
            "outbounds": [{"protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}],
        });
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("xray.json"), config.to_string()).unwrap();
        let _xray = Kill(Command::new("xray").args(["run", "-c"]).arg(dir.join("xray.json")).spawn().unwrap());

        // Subscription endpoint serving one base64-encoded link.
        let link = format!("vless://{UUID}@127.0.0.1:{server_port}?type=tcp&security=none#Test%20server");
        let body = base64::engine::general_purpose::STANDARD.encode(&link);
        let sub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sub_url = format!("http://{}/sub", sub_listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut s, _) = sub_listener.accept().await.unwrap();
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nsubscription-userinfo: upload=1; download=2; total=1000\r\nprofile-title: base64:0KLQtdGB0YI=\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        // Echo origin.
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = origin.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;

        let mut core = Core::open_store(Store::open(&dir).unwrap()).unwrap();
        core.state.settings.set_system_proxy = false;
        // "global" sends local addresses direct; this test's servers are local, so
        // a user rule sends them through the proxy.
        core.state.settings.routing_preset = "global".into();
        core.state.settings.custom_rules = vec![RoutingRule::ips(veil_config::RouteAction::Proxy, &["127.0.0.0/8"])];
        let mixed = free_port();
        core.state.settings.mixed_port = mixed;

        assert!(core.import("not a link").await.is_err());
        let msg = core.import(&sub_url).await.unwrap();
        assert!(msg.contains('1'), "{msg}");
        let snap = core.snapshot();
        assert_eq!(snap.subscriptions[0].name, "Тест");
        assert_eq!(snap.profiles.len(), 1);
        assert_eq!(snap.selected, Some(snap.profiles[0].id));

        core.ping_all().await.unwrap();
        assert!(core.state.profiles[0].latency_ms.is_some_and(|ms| ms > 0), "server should answer ping");

        core.connect().await.unwrap();
        assert!(core.snapshot().connected);
        let mut s = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
        s.write_all(format!("CONNECT {origin_addr} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = [0u8; 39];
        s.read_exact(&mut head).await.unwrap();
        assert!(head.starts_with(b"HTTP/1.1 200"));
        s.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        let t = core.traffic_source().read().await;
        assert!(t.connected && t.upload >= 4, "{} up", t.upload);

        // Switch servers mid-session: the open connection keeps working and
        // new connections use the new server, without reconnecting.
        let msg = core.import(&format!("vless://{UUID}@127.0.0.1:{server_port}?type=tcp#Second")).await.unwrap();
        assert!(msg.contains('1'), "{msg}");
        let second = core.state.profiles.iter().find(|p| p.name == "Second").unwrap().id;
        let t0 = Instant::now();
        core.select(second).await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(500), "switch took {:?}", t0.elapsed());
        assert!(core.snapshot().connected);
        s.write_all(b"pong").await.unwrap();
        s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");
        let mut s2 = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
        s2.write_all(format!("CONNECT {origin_addr} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        s2.read_exact(&mut head).await.unwrap();
        assert!(head.starts_with(b"HTTP/1.1 200"));
        core.set_preset("global").await.unwrap();

        // Per-app rule applied to the live session: this test binary gets blocked.
        let me = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned();
        let before = core.rules();
        assert!(core.set_rules(vec![RoutingRule::ips(veil_config::RouteAction::Direct, &["10.0.0.0/33"])]).await.is_err());
        assert_eq!(core.rules(), before, "invalid rules must not be saved");
        core.set_rules(vec![RoutingRule::processes(veil_config::RouteAction::Block, &[&me])]).await.unwrap();
        let mut s3 = TcpStream::connect(("127.0.0.1", mixed)).await.unwrap();
        s3.write_all(format!("CONNECT {origin_addr} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        s3.write_all(b"ping").await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s3.read_to_end(&mut got)).await;
        assert!(!String::from_utf8_lossy(&got).contains("ping"), "blocked app got data through");
        core.set_rules(Vec::new()).await.unwrap();

        core.disconnect().await;
        assert!(!core.snapshot().connected);
        // Settings survive a restart.
        let reopened = Core::open_store(Store::open(&dir).unwrap()).unwrap();
        assert_eq!(reopened.snapshot().profiles.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
