//! Persistent application state stored as JSON.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{Profile, Subscription};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionMode {
    #[default]
    Proxy,
    Tun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub mixed_port: u16,
    pub mode: ConnectionMode,
    pub set_system_proxy: bool,
    /// Base routing mode from [`crate::routing::PRESETS`] (`global` or
    /// `selected-only`). Older versions saved other names; those act as `global`.
    #[serde(default = "default_routing_preset")]
    pub routing_preset: String,
    /// User rules, checked before the base mode's rules.
    #[serde(default)]
    pub custom_rules: Vec<crate::routing::RoutingRule>,
    /// TUN mode (macOS): "Disconnect" puts the tunnel on standby instead of removing it, so
    /// connections that would go through the VPN are refused instead of leaking out directly.
    #[serde(default)]
    pub kill_switch: bool,
    /// macOS: ask GitHub once per start whether a newer release exists (the only request
    /// the app makes on its own; no telemetry). On unless the user turns it off.
    #[serde(default = "default_true")]
    pub check_updates: bool,
    /// Connect as soon as Veil opens (retried a few times: the network may not be up yet
    /// right after login). Off by default.
    #[serde(default)]
    pub auto_connect: bool,
    /// Start Veil (hidden, in the menu bar / tray) when the user logs in. Off by default.
    #[serde(default)]
    pub launch_at_login: bool,
    /// Kill switch (macOS): quitting Veil keeps the block (the helper holds the rules) instead of
    /// lifting it. Off by default: quitting lifts the block.
    #[serde(default)]
    pub keep_block_on_quit: bool,
    /// Kill switch (macOS): the helper restores a server-only block at boot, until Veil starts.
    /// Turns "Launch Veil when I log in" on, and cannot be turned off while it is on. Off by default.
    #[serde(default)]
    pub block_after_reboot: bool,
    /// macOS: the update package is downloaded by the helper directly from GitHub (three hosts,
    /// port 443, root only) instead of through the VPN. The signature is still checked by the app.
    /// Off by default.
    #[serde(default)]
    pub updates_direct: bool,
    /// macOS: hide the Dock icon and the Cmd-Tab entry. Veil stays in the menu bar; the window
    /// opens from the tray. Off by default. Applied at startup and when the setting changes.
    #[serde(default)]
    pub hide_dock_icon: bool,
    /// macOS kill switch: also let Tailscale's addresses through on its utun device.
    /// Off by default.
    #[serde(default)]
    pub allow_tailscale: bool,
}

fn default_true() -> bool {
    true
}

fn default_routing_preset() -> String {
    "global".into()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mixed_port: 2080,
            mode: ConnectionMode::Proxy,
            set_system_proxy: true,
            routing_preset: default_routing_preset(),
            custom_rules: Vec::new(),
            kill_switch: false,
            check_updates: true,
            auto_connect: false,
            launch_at_login: false,
            keep_block_on_quit: false,
            block_after_reboot: false,
            updates_direct: false,
            hide_dock_icon: false,
            allow_tailscale: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppState {
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub selected: Option<Uuid>,
    #[serde(default)]
    pub settings: Settings,
}

impl Settings {
    /// The base mode actually used: `routing_preset` if it is one of
    /// [`crate::routing::PRESETS`], otherwise `global` (e.g. an old, removed preset).
    pub fn routing_mode(&self) -> &'static str {
        crate::routing::PRESETS
            .iter()
            .find(|(n, _)| *n == self.routing_preset)
            .map_or("global", |(n, _)| *n)
    }

    /// Custom rules followed by the base mode's rules (`global` for an unknown name).
    pub fn routing(&self) -> crate::routing::RoutingConfig {
        let mut cfg = crate::routing::RoutingConfig::preset(self.routing_mode())
            .expect("routing_mode() returns a name from PRESETS");
        cfg.rules.splice(0..0, self.custom_rules.iter().cloned());
        cfg
    }
}

impl AppState {
    pub fn selected_profile(&self) -> Option<&Profile> {
        self.selected
            .and_then(|id| self.profiles.iter().find(|p| p.id == id))
            .or(self.profiles.first())
    }

    /// Replaces all profiles of a subscription, keeping the selection and pins
    /// of servers that survived. Each old server is matched to at most one new one: by server
    /// settings first, then by name when that name is unique on both sides. (Subscriptions
    /// often hold many servers with the same name; matching by name alone pinned them all.)
    pub fn replace_subscription_profiles(&mut self, sub_id: Uuid, mut fresh: Vec<Profile>) {
        let selected = self.selected_profile().filter(|p| p.subscription_id == Some(sub_id)).map(|p| p.id);
        let old: Vec<Profile> =
            self.profiles.iter().filter(|p| p.subscription_id == Some(sub_id)).cloned().collect();
        let matched = match_profiles(&old, &fresh);
        for (o, m) in old.iter().zip(&matched) {
            if let Some(j) = *m {
                fresh[j].pinned = o.pinned;
            }
        }
        let new_selected = selected
            .and_then(|id| old.iter().position(|o| o.id == id))
            .and_then(|i| matched[i])
            .map(|j| fresh[j].id);
        self.profiles.retain(|p| p.subscription_id != Some(sub_id));
        if selected.is_some() {
            self.selected = new_selected;
        }
        self.profiles.extend(fresh);
    }
}

/// For every old profile the index of the new profile it stands for, if any; one-to-one.
fn match_profiles(old: &[Profile], fresh: &[Profile]) -> Vec<Option<usize>> {
    let mut result = vec![None; old.len()];
    let mut taken = vec![false; fresh.len()];
    // 1. Exact match: same server config and same name.
    for (i, o) in old.iter().enumerate() {
        if let Some(j) = (0..fresh.len()).find(|&j| !taken[j] && fresh[j].server == o.server && fresh[j].name == o.name) {
            result[i] = Some(j);
            taken[j] = true;
        }
    }
    // 2. Same server config (renamed in subscription).
    for (i, o) in old.iter().enumerate() {
        if result[i].is_some() {
            continue;
        }
        if let Some(j) = (0..fresh.len()).find(|&j| !taken[j] && fresh[j].server == o.server) {
            result[i] = Some(j);
            taken[j] = true;
        }
    }
    // 3. Same name only when that name is globally unique on both sides.
    for (i, o) in old.iter().enumerate() {
        if result[i].is_some() {
            continue;
        }
        let old_total = old.iter().filter(|x| x.name == o.name).count();
        let fresh_total = fresh.iter().filter(|x| x.name == o.name).count();
        if old_total == 1
            && fresh_total == 1
            && let Some(j) = (0..fresh.len()).find(|&j| !taken[j] && fresh[j].name == o.name)
        {
            result[i] = Some(j);
            taken[j] = true;
        }
    }
    result
}

pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn open_default() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("dev", "veil", "veil")
            .context("cannot determine application support directory")?;
        Self::open(dirs.data_dir())
    }

    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        // state.json holds links, UUIDs, passwords and subscription URLs: owner only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(dir, fs::Permissions::from_mode(0o700)) {
                tracing::warn!("cannot restrict {}: {e}", dir.display());
            }
        }
        Ok(Self { path: dir.join("state.json") })
    }

    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap()
    }

    pub fn load(&self) -> Result<AppState> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("corrupt state.json"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AppState::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes atomically via a temporary file (mode 0600 on unix).
    pub fn save(&self, state: &AppState) -> Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(state)?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            // A fresh file, so the mode applies even if a stale (wider) temp file was left.
            match fs::remove_file(&tmp) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_link;

    #[test]
    fn save_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("veil-test-{}", Uuid::new_v4()));
        let store = Store::open(&dir).unwrap();
        assert!(store.load().unwrap().profiles.is_empty());
        let mut state = AppState::default();
        state.profiles.push(parse_link("trojan://a@b.com:443#x").unwrap());
        store.save(&state).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.profiles, state.profiles);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn state_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = std::env::temp_dir().join(format!("veil-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        // An older, world-readable state.json and a stale temp file.
        fs::write(dir.join("state.json"), b"{}").unwrap();
        fs::set_permissions(dir.join("state.json"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(dir.join("state.json.tmp"), b"x").unwrap();
        fs::set_permissions(dir.join("state.json.tmp"), fs::Permissions::from_mode(0o644)).unwrap();
        let store = Store::open(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        store.save(&AppState::default()).unwrap();
        assert_eq!(mode(&dir.join("state.json")), 0o600);
        assert!(!dir.join("state.json.tmp").exists());
        assert!(store.load().unwrap().profiles.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn kill_switch_defaults_off_for_old_settings() {
        let old = r#"{"settings":{"mixed_port":2080,"mode":"tun","set_system_proxy":true,"routing_preset":"global"}}"#;
        let state: AppState = serde_json::from_str(old).unwrap();
        assert!(!state.settings.kill_switch);
        assert!(!Settings::default().kill_switch);
        let s = Settings { kill_switch: true, ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert!(back.kill_switch);
    }

    #[test]
    fn kill_switch_options_default_off_for_old_settings() {
        // A state.json from before the phase 2 options loads, with all three off.
        let old = r#"{"settings":{"mixed_port":2080,"mode":"tun","set_system_proxy":true,"kill_switch":true}}"#;
        let state: AppState = serde_json::from_str(old).unwrap();
        assert!(state.settings.kill_switch);
        assert!(!state.settings.keep_block_on_quit);
        assert!(!state.settings.block_after_reboot);
        assert!(!state.settings.updates_direct);
        let on = Settings { keep_block_on_quit: true, block_after_reboot: true, updates_direct: true, ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&on).unwrap()).unwrap();
        assert!(back.keep_block_on_quit && back.block_after_reboot && back.updates_direct);
    }

    #[test]
    fn update_checks_default_on_for_old_settings() {
        // Saved by a version without the setting.
        let old = r#"{"mixed_port":2080,"mode":"proxy","set_system_proxy":true}"#;
        let s: Settings = serde_json::from_str(old).unwrap();
        assert!(s.check_updates);
        assert!(Settings::default().check_updates);
        // Turned off, it stays off.
        let off = Settings { check_updates: false, ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&off).unwrap()).unwrap();
        assert!(!back.check_updates);
    }

    #[test]
    fn selected_only_preset() {
        use crate::routing::{RouteAction, RoutingRule};
        let settings = Settings {
            routing_preset: "selected-only".into(),
            custom_rules: vec![RoutingRule::domains(RouteAction::Proxy, &["domain:youtube.com"])],
            ..Settings::default()
        };
        let r = settings.routing();
        assert_eq!(r.final_action, RouteAction::Direct);
        assert_eq!(r.rules.len(), 1);
        assert_eq!(r.rules[0].action, RouteAction::Proxy);
    }

    #[test]
    fn routing_mode_is_the_mode_in_use() {
        for (name, want) in [("global", "global"), ("selected-only", "selected-only"), ("ru-direct", "global"), ("", "global")] {
            let s = Settings { routing_preset: name.into(), ..Settings::default() };
            assert_eq!(s.routing_mode(), want, "{name}");
            assert_eq!(s.routing().final_action, crate::routing::RoutingConfig::preset(want).unwrap().final_action);
        }
    }

    #[test]
    fn old_routing_presets_fall_back_to_global() {
        use crate::routing::{RouteAction, RoutingConfig, RoutingRule};
        let global = RoutingConfig::preset("global").unwrap();
        for old in ["ru-direct", "proxy-all", "something-else"] {
            let json = format!(
                r#"{{"settings":{{"mixed_port":2080,"mode":"proxy","set_system_proxy":true,"routing_preset":"{old}","custom_rules":[{{"action":"direct","domain":["domain:example.com"]}}]}}}}"#
            );
            let state: AppState = serde_json::from_str(&json).unwrap();
            // The saved name is kept as is (the app maps it to "global" on start) ...
            assert_eq!(state.settings.routing_preset, old);
            // ... and routes like "global", user rules first.
            let r = state.settings.routing();
            assert_eq!(r.final_action, RouteAction::Proxy);
            assert_eq!(r.rules[0], RoutingRule::domains(RouteAction::Direct, &["domain:example.com"]));
            assert_eq!(r.rules[1..], global.rules[..]);
            assert!(!r.uses_geo_files());
        }
        // Settings without the field at all get the default.
        let state: AppState =
            serde_json::from_str(r#"{"settings":{"mixed_port":2080,"mode":"proxy","set_system_proxy":true}}"#).unwrap();
        assert_eq!(state.settings.routing_preset, "global");
    }

    #[test]
    fn subscription_refresh_keeps_selection() {
        let sub = Uuid::new_v4();
        let mut p = parse_link("trojan://a@b.com:443#x").unwrap();
        p.subscription_id = Some(sub);
        let mut state = AppState { selected: Some(p.id), ..Default::default() };
        state.profiles.push(p.clone());
        let mut fresh = parse_link("trojan://a@b.com:443#renamed").unwrap();
        fresh.subscription_id = Some(sub);
        state.replace_subscription_profiles(sub, vec![fresh.clone()]);
        assert_eq!(state.selected, Some(fresh.id));
        assert_eq!(state.profiles.len(), 1);
    }

    #[test]
    fn subscription_refresh_keeps_pins() {
        let sub = Uuid::new_v4();
        let mk = |link: &str| {
            let mut p = parse_link(link).unwrap();
            p.subscription_id = Some(sub);
            p
        };
        let mut state = AppState::default();
        let mut a = mk("trojan://a@a.com:443#Germany");
        a.pinned = true;
        state.profiles = vec![a, mk("trojan://b@b.com:443#France")];
        // Germany got a new password (same name); France is unchanged.
        state.replace_subscription_profiles(sub, vec![mk("trojan://new@a.com:443#Germany"), mk("trojan://b@b.com:443#France")]);
        let pinned: Vec<_> = state.profiles.iter().filter(|p| p.pinned).map(|p| p.name.as_str()).collect();
        assert_eq!(pinned, ["Germany"]);
    }

    #[test]
    fn subscription_refresh_does_not_pin_servers_that_share_a_name() {
        let sub = Uuid::new_v4();
        let mk = |link: &str| {
            let mut p = parse_link(link).unwrap();
            p.subscription_id = Some(sub);
            p
        };
        let mut state = AppState::default();
        let mut a = mk("trojan://a@a.com:443#Germany");
        a.pinned = true;
        state.profiles = vec![a, mk("trojan://b@b.com:443#Germany")];
        // The subscription reshuffled: new addresses, three servers named Germany.
        state.replace_subscription_profiles(
            sub,
            vec![
                mk("trojan://c@c.com:443#Germany"),
                mk("trojan://a@a.com:443#Germany"),
                mk("trojan://d@d.com:443#Germany"),
            ],
        );
        let pinned: Vec<_> = state.profiles.iter().filter(|p| p.pinned).collect();
        assert_eq!(pinned.len(), 1);
        assert!(format!("{:?}", pinned[0].server).contains("a.com"));
    }

    #[test]
    fn subscription_refresh_does_not_transfer_pin_to_new_duplicate_name() {
        let sub = Uuid::new_v4();
        let mk = |link: &str| {
            let mut p = parse_link(link).unwrap();
            p.subscription_id = Some(sub);
            p
        };
        let mut state = AppState::default();
        let mut a = mk("trojan://a@a.com:443#Germany");
        a.pinned = true;
        state.profiles = vec![a, mk("trojan://b@b.com:443#Germany")];
        // The pinned Germany server disappeared and a different Germany server appeared.
        state.replace_subscription_profiles(
            sub,
            vec![mk("trojan://c@c.com:443#Germany"), mk("trojan://b@b.com:443#Germany")],
        );
        assert!(state.profiles.iter().all(|p| !p.pinned));
    }
}
