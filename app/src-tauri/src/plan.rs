//! The connection decisions of the app as pure functions: the kill switch transitions, the stall
//! state and the automatic reconnect. No Tauri and no helper calls live here, so this file builds
//! and tests on its own (see `core.rs` for the I/O that acts on the decisions).

use std::time::Duration;

/// The connection as far as the kill switch and the stall state are concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Session {
    Off,
    Running,
    /// TUN up and carrying traffic, but the helper reports that the server does not answer.
    Stalled,
    /// TUN up, VPN traffic refused.
    Standby,
}

/// The session of the TUN or proxy connection held by `Core`. `conn_is_tun` is false for a
/// proxy session, which is never stalled.
pub fn session_of(conn_is_tun: bool, standby: bool, stalled: bool) -> Session {
    if standby {
        Session::Standby
    } else if conn_is_tun && stalled {
        Session::Stalled
    } else {
        Session::Running
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserEvent {
    Connect,
    /// The user's "Disconnect".
    Disconnect,
    /// The app is quitting.
    Quit,
    /// Mode or kill switch changed.
    SettingsChanged,
}

/// What to do with the helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Nothing,
    /// A new session (`Start`).
    Start,
    /// `Standby { on: false }` (after an `Update`).
    Resume,
    /// `Request::Reconnect`: the running tunnel dials the server's addresses again.
    Reconnect,
    /// `Standby { on: true }`; on failure a full stop.
    EnterStandby,
    /// Full `Stop`: tunnel, routes and DNS removed.
    Stop,
    /// `Stop`, then `Start`.
    Restart,
}

/// The kill switch and stall decisions, free of I/O. `standby_allowed`: kill switch on, TUN mode,
/// TUN in the helper (see `Core::standby_allowed`).
pub fn plan(session: Session, event: UserEvent, standby_allowed: bool) -> Step {
    use {Session as S, Step as T, UserEvent as E};
    match (event, session) {
        (E::Connect, S::Off) => T::Start,
        (E::Connect, S::Running) => T::Nothing,
        (E::Connect, S::Stalled) => T::Reconnect,
        (E::Connect, S::Standby) if standby_allowed => T::Resume,
        (E::Connect, S::Standby) => T::Restart,
        // A stalled tunnel is disconnected exactly like a healthy one.
        (E::Disconnect, S::Running | S::Stalled) if standby_allowed => T::EnterStandby,
        (E::Disconnect, S::Running | S::Stalled) => T::Stop,
        (E::Disconnect, S::Standby) if standby_allowed => T::Nothing,
        (E::Disconnect, S::Standby) => T::Stop,
        (E::Disconnect, S::Off) => T::Nothing,
        (E::Quit, S::Off) => T::Nothing,
        (E::Quit, _) => T::Stop,
        (E::SettingsChanged, S::Standby) if !standby_allowed => T::Stop,
        (E::SettingsChanged, _) => T::Nothing,
    }
}

/// Failed connections to the VPN in a row (since its last answer) that count as "connections
/// failing": the stall is then more than silence, and an automatic reconnect may follow.
pub const AUTO_RECONNECT_FAILURES: u32 = 3;

/// The least time between two automatic reconnects.
pub const AUTO_RECONNECT_BACKOFF: Duration = Duration::from_secs(60);

/// Whether the helper's failed-connection count says that connections fail (not just that the
/// VPN is silent).
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn connections_failing(proxy_failures: u32) -> bool {
    proxy_failures >= AUTO_RECONNECT_FAILURES
}

/// Whether the app reconnects by itself now (design, open question 1): only while the tunnel is
/// stalled because connections fail, once per stall episode, and at least [`AUTO_RECONNECT_BACKOFF`]
/// after the last automatic reconnect. `done_this_episode` is set by an automatic reconnect and
/// cleared when the stall ends; `since_last` is the time since the last automatic reconnect of any
/// episode (None: never).
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn decide_auto_reconnect(
    stalled: bool,
    failing: bool,
    done_this_episode: bool,
    since_last: Option<Duration>,
) -> bool {
    stalled && failing && !done_this_episode && since_last.is_none_or(|d| d >= AUTO_RECONNECT_BACKOFF)
}

/// The server's IP address from an endpoint as the helper reports it (`ip:port`, or
/// `[ipv6]:port`).
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn endpoint_ip(endpoint: &str) -> &str {
    let host = endpoint.rsplit_once(':').map_or(endpoint, |(host, _)| host);
    host.trim_start_matches('[').trim_end_matches(']')
}

/// Whether the helper's endpoint source is not a fresh answer: the last known address is in use.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn endpoint_cached(source: Option<&str>) -> bool {
    matches!(source, Some("cached" | "saved"))
}

/// The note shown while the server is dialled at its last known address.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
pub fn cached_notice(endpoints: &[String]) -> String {
    let ip = endpoints.first().map_or("unknown address", |e| endpoint_ip(e));
    format!("Cannot resolve the server; using the last known address ({ip}).")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_goes_to_standby_only_with_the_kill_switch() {
        assert_eq!(plan(Session::Running, UserEvent::Disconnect, true), Step::EnterStandby);
        assert_eq!(plan(Session::Running, UserEvent::Disconnect, false), Step::Stop);
        assert_eq!(plan(Session::Off, UserEvent::Disconnect, true), Step::Nothing);
        assert_eq!(plan(Session::Off, UserEvent::Disconnect, false), Step::Nothing);
        // Already off (standby): a second click changes nothing; without permission it stops.
        assert_eq!(plan(Session::Standby, UserEvent::Disconnect, true), Step::Nothing);
        assert_eq!(plan(Session::Standby, UserEvent::Disconnect, false), Step::Stop);
    }

    #[test]
    fn connect_resumes_from_standby() {
        assert_eq!(plan(Session::Off, UserEvent::Connect, true), Step::Start);
        assert_eq!(plan(Session::Off, UserEvent::Connect, false), Step::Start);
        assert_eq!(plan(Session::Running, UserEvent::Connect, true), Step::Nothing);
        assert_eq!(plan(Session::Standby, UserEvent::Connect, true), Step::Resume);
        assert_eq!(plan(Session::Standby, UserEvent::Connect, false), Step::Restart);
    }

    #[test]
    fn quit_always_stops() {
        for allowed in [true, false] {
            assert_eq!(plan(Session::Running, UserEvent::Quit, allowed), Step::Stop);
            assert_eq!(plan(Session::Standby, UserEvent::Quit, allowed), Step::Stop);
            assert_eq!(plan(Session::Off, UserEvent::Quit, allowed), Step::Nothing);
        }
    }

    #[test]
    fn settings_change_ends_a_standby_that_is_no_longer_allowed() {
        // Mode switched to Proxy, or the kill switch turned off.
        assert_eq!(plan(Session::Standby, UserEvent::SettingsChanged, false), Step::Stop);
        assert_eq!(plan(Session::Standby, UserEvent::SettingsChanged, true), Step::Nothing);
        // A running or stopped session is left to the mode switch itself.
        for allowed in [true, false] {
            assert_eq!(plan(Session::Running, UserEvent::SettingsChanged, allowed), Step::Nothing);
            assert_eq!(plan(Session::Off, UserEvent::SettingsChanged, allowed), Step::Nothing);
        }
    }

    #[test]
    fn connect_while_stalled_reconnects() {
        for allowed in [true, false] {
            assert_eq!(plan(Session::Stalled, UserEvent::Connect, allowed), Step::Reconnect);
        }
    }

    #[test]
    fn connect_while_healthy_does_nothing() {
        for allowed in [true, false] {
            assert_eq!(plan(Session::Running, UserEvent::Connect, allowed), Step::Nothing);
        }
    }

    #[test]
    fn disconnect_while_stalled_matches_running() {
        for allowed in [true, false] {
            assert_eq!(
                plan(Session::Stalled, UserEvent::Disconnect, allowed),
                plan(Session::Running, UserEvent::Disconnect, allowed)
            );
        }
        assert_eq!(plan(Session::Stalled, UserEvent::Disconnect, true), Step::EnterStandby);
        assert_eq!(plan(Session::Stalled, UserEvent::Disconnect, false), Step::Stop);
    }

    #[test]
    fn quit_while_stalled_stops() {
        for allowed in [true, false] {
            assert_eq!(plan(Session::Stalled, UserEvent::Quit, allowed), Step::Stop);
        }
    }

    #[test]
    fn settings_change_while_stalled_does_nothing() {
        for allowed in [true, false] {
            assert_eq!(plan(Session::Stalled, UserEvent::SettingsChanged, allowed), Step::Nothing);
        }
    }

    #[test]
    fn session_is_stalled_only_for_active_tun() {
        // An active TUN that the helper reports as stalled.
        assert_eq!(session_of(true, false, true), Session::Stalled);
        // Standby wins: a standby is never shown as stalled.
        assert_eq!(session_of(true, true, true), Session::Standby);
        assert_eq!(session_of(true, true, false), Session::Standby);
        // Healthy TUN, and a proxy session even if a stale flag says stalled.
        assert_eq!(session_of(true, false, false), Session::Running);
        assert_eq!(session_of(false, false, true), Session::Running);
        assert_eq!(session_of(false, false, false), Session::Running);
    }

    #[test]
    fn decide_auto_reconnect_once_per_episode() {
        // Stalled by failing connections, first episode: reconnect.
        assert!(decide_auto_reconnect(true, true, false, None));
        // The automatic reconnect of this episode was already made: not again.
        assert!(!decide_auto_reconnect(true, true, true, None));
    }

    #[test]
    fn decide_auto_reconnect_respects_the_backoff() {
        assert!(!decide_auto_reconnect(true, true, false, Some(Duration::from_secs(59))));
        assert!(decide_auto_reconnect(true, true, false, Some(Duration::from_secs(60))));
        assert!(decide_auto_reconnect(true, true, false, Some(Duration::from_secs(600))));
    }

    #[test]
    fn decide_auto_reconnect_not_on_silence_or_health() {
        // Silence alone (no failing connections) only shows the stall; the user decides.
        assert!(!decide_auto_reconnect(true, false, false, None));
        // Not stalled: nothing to do.
        assert!(!decide_auto_reconnect(false, true, false, None));
        assert!(!decide_auto_reconnect(false, false, false, None));
    }

    #[test]
    fn connections_failing_needs_three_failures() {
        assert!(!connections_failing(0));
        assert!(!connections_failing(2));
        assert!(connections_failing(3));
    }

    #[test]
    fn endpoint_ip_drops_the_port_and_brackets() {
        assert_eq!(endpoint_ip("203.0.113.7:443"), "203.0.113.7");
        assert_eq!(endpoint_ip("[2001:db8::7]:443"), "2001:db8::7");
    }

    #[test]
    fn cached_and_saved_endpoints_are_noticed() {
        assert!(endpoint_cached(Some("cached")));
        assert!(endpoint_cached(Some("saved")));
        assert!(!endpoint_cached(Some("fresh")));
        assert!(!endpoint_cached(None));
        let notice = cached_notice(&["203.0.113.7:443".to_string()]);
        assert_eq!(notice, "Cannot resolve the server; using the last known address (203.0.113.7).");
    }
}
