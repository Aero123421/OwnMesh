//! Honest Windows per-command sandbox tier descriptor.
//!
//! Windows confinement is layered. Only tiers that confine the kernel
//! filesystem *and* network view may report [`EnforcementTier::Full`]; a Job
//! Object alone bounds process lifetime and resources but confines nothing,
//! so it reports `BaselineOnly` and policy fails closed to `Ask`.

use super::{EnforcementTier, NetworkConfinement, SandboxCapabilities};
use serde::{Deserialize, Serialize};

/// Windows sandbox tiers, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsTier {
    /// Tier 0: Job Object (kill-on-close, process/memory limits, no UI).
    JobObjectBaseline,
    /// Tier 1: Low integrity level: writes limited to low-IL locations, reads
    /// and network unconfined.
    LowIntegrityReadOnly,
    /// Tier 2: headless AppContainer: capability-based FS and network denial,
    /// with brokered workspace ACLs.
    AppContainerHeadless,
    /// Tier 3: broker-installed WFP filters plus a `WRITE_RESTRICTED` token.
    BrokerWfpWriteRestricted,
}

impl WindowsTier {
    /// Every tier in ascending strength.
    pub const ALL: [Self; 4] = [
        Self::JobObjectBaseline,
        Self::LowIntegrityReadOnly,
        Self::AppContainerHeadless,
        Self::BrokerWfpWriteRestricted,
    ];

    /// Numeric tier (0–3).
    #[must_use]
    pub const fn level(self) -> u8 {
        match self {
            Self::JobObjectBaseline => 0,
            Self::LowIntegrityReadOnly => 1,
            Self::AppContainerHeadless => 2,
            Self::BrokerWfpWriteRestricted => 3,
        }
    }

    /// Enforcement this tier honestly provides.
    #[must_use]
    pub const fn enforcement(self) -> EnforcementTier {
        match self {
            // Low IL confines writes only; reads and network stay open, so it
            // is not kernel FS/network confinement and must fail closed.
            Self::JobObjectBaseline | Self::LowIntegrityReadOnly => EnforcementTier::BaselineOnly,
            Self::AppContainerHeadless => EnforcementTier::Partial,
            Self::BrokerWfpWriteRestricted => EnforcementTier::Full,
        }
    }

    const fn network(self) -> NetworkConfinement {
        match self {
            Self::JobObjectBaseline | Self::LowIntegrityReadOnly => NetworkConfinement::None,
            Self::AppContainerHeadless => NetworkConfinement::SocketFamily,
            Self::BrokerWfpWriteRestricted => NetworkConfinement::SocketFamilyAndTcpPorts,
        }
    }

    const fn gap(self) -> &'static str {
        match self {
            Self::JobObjectBaseline => "job object only: no filesystem or network confinement",
            Self::LowIntegrityReadOnly => "low integrity: reads and network are not confined",
            Self::AppContainerHeadless => {
                "appcontainer: loopback and broker-granted ACLs are not WFP-enforced"
            }
            Self::BrokerWfpWriteRestricted => "",
        }
    }
}

/// Describe the host given the strongest tier actually active for
/// per-command launches (`None` when no tier is applied).
#[must_use]
pub fn windows_capabilities(active: Option<WindowsTier>) -> SandboxCapabilities {
    let (tier, network, gaps) = match active {
        None => (
            EnforcementTier::Unavailable,
            NetworkConfinement::None,
            vec!["no windows sandbox tier is applied to per-command launches".to_owned()],
        ),
        Some(active) => {
            let gaps = [active.gap()]
                .into_iter()
                .filter(|gap| !gap.is_empty())
                .map(str::to_owned)
                .collect();
            (active.enforcement(), active.network(), gaps)
        }
    };
    SandboxCapabilities {
        platform: "windows".into(),
        mechanism: active.map_or_else(
            || "none".to_owned(),
            |tier| format!("windows_tier_{}", tier.level()),
        ),
        tier,
        landlock_abi: None,
        seccomp_filter: false,
        network,
        gaps,
    }
}

/// Strongest tier this build applies to per-command launches. No Windows
/// confinement tier is wired into the launcher yet.
#[cfg(windows)]
#[must_use]
pub(crate) const fn host_active_tier() -> Option<WindowsTier> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_are_ordered_and_numbered_zero_to_three() {
        let levels: Vec<u8> = WindowsTier::ALL.iter().map(|tier| tier.level()).collect();
        assert_eq!(levels, [0, 1, 2, 3]);
        assert!(WindowsTier::ALL.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn only_tier_three_reports_full_enforcement() {
        let full: Vec<WindowsTier> = WindowsTier::ALL
            .into_iter()
            .filter(|tier| tier.enforcement() == EnforcementTier::Full)
            .collect();
        assert_eq!(full, [WindowsTier::BrokerWfpWriteRestricted]);
        assert!(
            windows_capabilities(Some(WindowsTier::BrokerWfpWriteRestricted))
                .gaps
                .is_empty()
        );
    }

    #[test]
    fn baseline_and_missing_tiers_fail_closed() {
        let none = windows_capabilities(None);
        assert_eq!(none.tier, EnforcementTier::Unavailable);
        assert!(!none.can_enforce());
        assert_eq!(none.mechanism, "none");
        let baseline = windows_capabilities(Some(WindowsTier::JobObjectBaseline));
        assert_eq!(baseline.tier, EnforcementTier::BaselineOnly);
        assert!(!baseline.can_enforce());
        assert_eq!(baseline.network, NetworkConfinement::None);
        assert!(baseline.gaps[0].contains("no filesystem"));
    }

    #[test]
    fn weaker_tiers_name_their_gaps() {
        let low = windows_capabilities(Some(WindowsTier::LowIntegrityReadOnly));
        assert_eq!(low.tier, EnforcementTier::BaselineOnly);
        assert!(!low.can_enforce());
        let app = windows_capabilities(Some(WindowsTier::AppContainerHeadless));
        assert_eq!(app.tier, EnforcementTier::Partial);
        for caps in [low, app] {
            assert_eq!(caps.gaps.len(), 1);
            assert!(caps.mechanism.starts_with("windows_tier_"));
        }
    }
}
