pub mod write_policy;
pub mod app_profile;
pub mod identity;
pub mod legacy_identity;
pub mod cli;
pub mod native_workspace;
pub mod desktop_core;
mod sync;
pub use sync::central::controller::enabled as central_sync_available;
mod config;
mod connect;
mod connection_probe;
mod diagnostics;
mod error;
mod fsutil;
pub mod aws;
mod gcp;
pub mod host_start;
pub mod identity_migration;
mod ipc;
mod known_hosts;
#[cfg(target_os = "macos")]
pub mod macos_install;
pub mod mcp;
pub mod mcp_setup;
mod os_auth;
mod process;
mod secrets;
mod session;
mod settings_io;
mod ssh;
mod tailscale;
mod tray;
mod websocket_tls;
pub mod vault;

/// Set to `1` by a client on the Lunport it starts (host_start.rs `host_command`).
/// main.rs reads it, then removes it before anything else runs.
pub const START_HIDDEN_ENV: &str = "LUNPORT_START_HIDDEN";

/// Whether the main window starts hidden, from the value of `LUNPORT_START_HIDDEN`; nothing else
/// decides it. A restart (an update's "Install & restart") reuses the arguments, the host flag
/// included, but inherits an environment without the variable, so it comes back with its window.
pub fn starts_hidden(value: Option<&std::ffi::OsStr>) -> bool {
    value == Some(std::ffi::OsStr::new("1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only programs of one version pass this variable to each other (a client starts the app, the desktop reads it), so it takes the
    /// app's variable prefix without a fallback to an older name.
    #[test]
    fn the_hidden_start_variable_has_the_app_prefix() {
        assert_eq!(START_HIDDEN_ENV, "LUNPORT_START_HIDDEN");
    }

    #[test]
    fn only_the_hidden_start_variable_starts_the_window_hidden() {
        use std::ffi::OsStr;
        assert!(starts_hidden(Some(OsStr::new("1"))));
        assert!(!starts_hidden(None));
        assert!(!starts_hidden(Some(OsStr::new(""))));
        assert!(!starts_hidden(Some(OsStr::new("0"))));
        assert!(!starts_hidden(Some(OsStr::new("true"))));
    }

    /// A normal launch, a client's start (the MCP adapter's, `lunport connect`'s) and its restart
    /// after an update: visible, hidden, visible. The environments are what each start sees;
    /// main.rs removes the variable.
    #[test]
    fn a_restart_of_a_client_started_lunport_shows_its_window() {
        use std::collections::HashMap;
        use std::ffi::OsStr;
        let hidden =
            |env: &HashMap<&str, &str>| starts_hidden(env.get(START_HIDDEN_ENV).map(OsStr::new));

        let normal_launch = HashMap::new();
        assert!(!hidden(&normal_launch));

        // host_start.rs `host_command` sets it; the desktop reads it and then removes it from the process.
        let mut client_start = HashMap::from([(START_HIDDEN_ENV, "1")]);
        assert!(hidden(&client_start));
        client_start.remove(START_HIDDEN_ENV);

        // The updater restarts with the same arguments (`--host`) and this process's environment.
        let restart = client_start;
        assert!(!hidden(&restart));
    }
}
