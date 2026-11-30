//! macOS LaunchAgent descriptor for `ownmeshd`.
//!
//! `KeepAlive { SuccessfulExit = false }` relaunches only after a failure
//! (a clean stop stays stopped), `ThrottleInterval = 5` bounds relaunch
//! storms, `ProcessType = Background` keeps the agent off the interactive
//! QoS tier, and `Umask = 63` (`0o077`) keeps every file it creates private.

use super::{xml_escape, ServicePaths, SERVICE_LABEL};

/// Render a macOS LaunchAgent plist.
///
/// Docs: https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html
#[must_use]
pub fn render_launch_agent_plist(paths: &ServicePaths) -> String {
    let exe = xml_escape(&paths.exe_str());
    let config = xml_escape(&paths.config_str());
    let state = xml_escape(&paths.state_str());
    let runtime = xml_escape(&paths.runtime_str());
    let label = xml_escape(SERVICE_LABEL);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>Umask</key>
  <integer>63</integer>
  <key>EnvironmentVariables</key>
  <dict>
    <key>OWNMESH_CONFIG_DIR</key>
    <string>{config}</string>
    <key>OWNMESH_STATE_DIR</key>
    <string>{state}</string>
    <key>OWNMESH_RUNTIME_DIR</key>
    <string>{runtime}</string>
  </dict>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::sample_paths;
    use super::*;

    #[test]
    fn launch_agent_is_user_agent_not_daemon() {
        let (_dir, sp) = sample_paths();
        let plist = render_launch_agent_plist(&sp);
        assert!(plist.contains(SERVICE_LABEL));
        assert!(plist.contains("RunAtLoad"));
        assert!(!plist.contains("LaunchDaemon"));
    }

    #[test]
    fn launch_agent_relaunches_only_on_failure_with_private_umask() {
        let (_dir, sp) = sample_paths();
        let plist = render_launch_agent_plist(&sp);
        assert!(plist.contains(
            "<key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>"
        ));
        assert!(!plist.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(plist.contains("<key>ThrottleInterval</key>\n  <integer>5</integer>"));
        assert!(plist.contains("<key>ProcessType</key>\n  <string>Background</string>"));
        assert!(plist.contains("<key>Umask</key>\n  <integer>63</integer>"));
    }
}
