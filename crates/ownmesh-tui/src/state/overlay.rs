//! Exclusive overlays with typed payloads (`AppState::overlay` holds at most one).

use super::slot::ReqId;
use super::wizard::{SetupRequest, WizardState};
use crate::model::{CustodyFinding, CustodyPrompt};
use crate::sanitize::SafeText;

/// Browser-confirmed approval decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

impl Decision {
    /// `ownmesh approval <verb>`.
    #[must_use]
    pub const fn cli_verb(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

/// Confirmation before handing the terminal to the approval CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmDecision {
    pub decision: Decision,
    /// Exact, validated approval id passed after `--`.
    pub exact_id: String,
    pub capability: SafeText,
}

/// Ancestor custody repair prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyState {
    pub findings: Vec<CustodyFinding>,
    pub prompt: CustodyPrompt,
    pub error: Option<SafeText>,
    /// Setup to run once custody is clean.
    pub then: SetupRequest,
    /// In-flight repair request.
    pub repairing: Option<ReqId>,
}

/// Command palette input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaletteState {
    pub query: String,
    pub cursor: usize,
}

/// The single active overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Overlay {
    Help,
    Palette(PaletteState),
    Wizard(WizardState),
    Connector,
    Custody(CustodyState),
    Confirm(ConfirmDecision),
}
