//! Zero-allocation i18n for en-US / ja-JP / zh-Hans / ru-RU.
//!
//! [`Msg`] is generated from one key list and every locale is an exhaustive
//! `const fn` match, so a missing key is a compile error, a duplicate key is
//! an unreachable-pattern error, and an empty translation fails the
//! const assertion below. `--check-i18n` re-checks at runtime
//! and additionally compares `{placeholder}` sets across locales.

mod en;
mod ja;
mod ru;
mod zh;

macro_rules! messages {
    ($($name:ident),+ $(,)?) => {
        /// Every user-visible message key.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Msg {
            $($name),+
        }

        impl Msg {
            /// Stable catalog of every key, in declaration order.
            pub const ALL: &'static [Msg] = &[$(Msg::$name),+];

            /// Stable key name used in completeness reports.
            #[must_use]
            pub const fn key(self) -> &'static str {
                match self {
                    $(Msg::$name => stringify!($name)),+
                }
            }
        }
    };
}

/// Define one locale as an exhaustive `const fn(Msg) -> &'static str`.
macro_rules! catalog {
    ($vis:vis fn $fn_name:ident { $($name:ident => $text:literal),+ $(,)? }) => {
        #[must_use]
        $vis const fn $fn_name(msg: super::Msg) -> &'static str {
            match msg {
                $(super::Msg::$name => $text),+
            }
        }
    };
}
use catalog;

/// Supported UI languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    EnUs,
    JaJp,
    ZhHans,
    RuRu,
}

impl Lang {
    pub const ALL: [Lang; 4] = [Self::EnUs, Self::JaJp, Self::ZhHans, Self::RuRu];

    /// Parse a BCP 47 tag, a POSIX locale (`ja_JP.UTF-8`, `ru_RU@euro`), or a
    /// common alias; unknown tags fall back to en-US.
    #[must_use]
    pub fn parse(tag: &str) -> Self {
        // POSIX `language_TERRITORY.codeset@modifier`: drop codeset/modifier.
        let tag = tag.trim().split(['.', '@']).next().unwrap_or_default();
        match tag.to_ascii_lowercase().replace('_', "-").as_str() {
            "ja" | "ja-jp" | "jp" => Self::JaJp,
            "zh" | "zh-cn" | "zh-hans" | "zh-sg" => Self::ZhHans,
            "ru" | "ru-ru" => Self::RuRu,
            _ => Self::EnUs,
        }
    }

    #[must_use]
    pub const fn bcp47(self) -> &'static str {
        match self {
            Self::EnUs => "en-US",
            Self::JaJp => "ja-JP",
            Self::ZhHans => "zh-Hans",
            Self::RuRu => "ru-RU",
        }
    }

    /// Language name in its own script (shown in pickers).
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::EnUs => "English",
            Self::JaJp => "日本語",
            Self::ZhHans => "简体中文",
            Self::RuRu => "Русский",
        }
    }
}

/// Translate `msg` into `lang`. Never allocates.
#[must_use]
pub const fn t(lang: Lang, msg: Msg) -> &'static str {
    match lang {
        Lang::EnUs => en::text(msg),
        Lang::JaJp => ja::text(msg),
        Lang::ZhHans => zh::text(msg),
        Lang::RuRu => ru::text(msg),
    }
}

const fn all_non_empty() -> bool {
    let mut i = 0;
    while i < Msg::ALL.len() {
        let mut l = 0;
        while l < Lang::ALL.len() {
            if t(Lang::ALL[l], Msg::ALL[i]).trim_ascii().is_empty() {
                return false;
            }
            l += 1;
        }
        i += 1;
    }
    true
}

// Compile-time guarantee: no locale ships an empty or blank message.
const _: () = assert!(all_non_empty(), "empty translation in i18n catalog");

/// `{name}` placeholders in a message, sorted.
fn placeholders(text: &str) -> Vec<&str> {
    let mut found: Vec<&str> = text
        .match_indices('{')
        .filter_map(|(start, _)| {
            let rest = &text[start + 1..];
            let end = rest.find('}')?;
            let name = &rest[..end];
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                .then_some(name)
        })
        .collect();
    found.sort_unstable();
    found
}

/// Runtime completeness report (CI `--check-i18n`). Empty means OK.
#[must_use]
pub fn completeness_report() -> Vec<String> {
    let mut issues = Vec::new();
    for msg in Msg::ALL {
        let reference = placeholders(t(Lang::EnUs, *msg));
        for lang in Lang::ALL {
            let text = t(lang, *msg);
            if text.trim().is_empty() {
                issues.push(format!("{}: empty {}", lang.bcp47(), msg.key()));
            }
            if placeholders(text) != reference {
                issues.push(format!(
                    "{}: placeholder mismatch in {} (expected {reference:?})",
                    lang.bcp47(),
                    msg.key()
                ));
            }
        }
    }
    issues
}

messages! {
    AppName,
    AgentChecking, AgentNotRunning, AgentRefused, AgentError,
    AgentOfflineHelp, AgentRefusedHelp, AgentErrorHelp, AgentLive,
    HeaderPending, HeaderNotEnrolled, TooSmall,
    NavOverview, NavApprovals, NavDevices, NavWorkspaces, NavSessions,
    NavTransfers, NavActivity, NavDiagnostics, NavSettings, NavPasskeys,
    HintMove, HintOpen, HintBack, HintRefresh, HintTabs, HintCommands, HintHelp,
    HintQuit, HintApprove, HintDeny, HintRun, HintChange, HintSave, HintClose,
    HintConfirm, HintCancel, HintNext, StateLoading, StateFailed, StateStale,
    BlockAgentOffline, BlockAgentRefused, BlockAgentChecking, BlockNotConfigured,
    BlockSignInRequired, BlockCliMissing,
    Unknown, ValueNone, Yes, No, NoSelection,
    FieldId, FieldState, FieldCapability, FieldReason, FieldCreated, FieldDecided,
    FieldExpires, FieldRequester, FieldRule, FieldName, FieldEnrollment,
    FieldConnection, FieldVersion, FieldLastSeen, FieldRoot, FieldLabel,
    FieldGeneration, FieldKind, FieldTitle, FieldSize, FieldDirectory,
    FieldWorkspace, FieldPid, FieldSource, FieldDestination, FieldBytes,
    FieldReceived, FieldDigest, FieldDetail, FieldEndpoint, FieldUptime, FieldServer,
    DashReady, DashFinishSetup, DashAttention, DashChecks, DashSystem, DashActions,
    DashWaiting, DashMorePending, DashNextStep,
    ReadyServer, ReadyAccount, ReadyDevice, ReadyAgent,
    ReadyConfigured, ReadyNotConfigured, ReadyLoginRecorded, ReadySignInRequired,
    ReadyEnrolled, ReadyNotEnrolled, ReadyRunning, ReadyAutostartMissing,
    ReadyNotReachable, ReadyNotInstalled, ReadyRefused, ReadyChecking,
    ReadyLocalUnreadable,
    ActSetup, ActSetupDesc, ActRepairAgent, ActRepairAgentDesc, ActApprovals,
    ActApprovalsDesc, ActConnector, ActConnectorDesc, ActReauth, ActReauthDesc,
    ActDiagnostics, ActDiagnosticsDesc,
    SumPending, SumSessions, SumWorkspaces,
    KpiAwaiting, KpiAllClear, KpiActive, KpiEnforced, KpiNotEnforced,
    ApprovalsEmpty, ApprovalsBrowserFlow, ApprovalsAlreadyDecided, ApprovalsApplied,
    ApprovalsFailed, ApprovalsTimedOut, ApprovalsCancelled, ApprovalsIdUnsafe,
    StatusPending, StatusApproved, StatusDenied, StatusExpired,
    ConfirmApproveTitle, ConfirmDenyTitle, ConfirmDecisionBody,
    DevicesInventory, DevicesHint, DevicesEmpty, DevicesTruncated,
    DevicesThisDevice, DevicesTokenNotSaved, DevicesLoginRejected,
    WorkspacesEmpty, WorkspacesEnforced,
    SessionsEmpty,
    TransfersEmpty, TransfersLocalPlan, TransfersLocalCopy, TransfersRelayOff,
    TransfersRelayFailClosed, TransfersNoLanPromise,
    ActivityNoSource, ActivityHint,
    DiagNotRun, DiagRunning, DiagHealthy, DiagWarnings, DiagErrors, DiagEmpty,
    CheckPass, CheckWarn, CheckFail,
    SettingsLang, SettingsPreset, SettingsColor, SettingsGlyphs, SettingsMotion,
    SettingsSaveRow, SettingsSaved, SettingsNotSaved, SettingsNoChanges,
    SettingsUnsaved, SettingsFromEnv, SettingsUnreadable, SettingsRulesKept,
    SettingsRemoteMcp, SettingsFullAccessRules, SettingsSaving, SettingsCustomLocked,
    ColorTrue, Color256, Color16, ColorNone, ColorHigh, GlyphsUnicode, GlyphsAscii,
    PresetWorkspaceOnly, PresetRecommended, PresetDeveloper, PresetFullUser,
    PresetFullAccess, PresetCustom, PresetWorkspaceOnlyDesc, PresetRecommendedDesc,
    PresetDeveloperDesc, PresetFullUserDesc, PresetFullAccessDesc, PresetCustomDesc,
    PasskeysUse, PasskeysNoList, PasskeysHint,
    WizardTitle, WizardWelcome, WizardWelcomeBody, WizardServer, WizardServerHelp,
    WizardLangStep, WizardPresetStep, WizardCustomKept, WizardConfirmStep,
    WizardConfirmNext, WizardFullAccessNote, WizardDone, WizardSaveOk,
    WizardDoneAgentDown, WizardFailed, WizardFailedBody, WizardCancelled,
    WizardUrlInvalid, WizardPreparing,
    StepStart, StepServer, StepLanguage, StepAccess, StepReview,
    Cancel, Confirm,
    HelpTitle, HelpJump, HelpCycle, HelpMove, HelpOpen, HelpBack, HelpRefresh, HelpCommands,
    HelpDecide, HelpSetup, HelpQuit,
    PaletteTitle, PaletteEmpty, PaletteSearch, PaletteNav, PaletteActions,
    CmdGoto, CmdWizard, CmdHelp, CmdQuit, CmdApprove, CmdDeny, CmdRefresh, CmdReauth,
    CmdConnector,
    ConnTitle, ConnIntro, ConnUrl, ConnSetupFirst, ConnStep1, ConnStep2, ConnLinger,
    CustodyTitle, CustodyUnknown, CustodyOwnedOnly, CustodyOwnedAndOther,
    CustodyOthersOnly, CustodyKeysUnknown, CustodyKeysOwnedOnly,
    CustodyKeysOwnedAndOther, CustodyKeysOthersOnly, CustodyNoFindings,
    CustodyChecking, CustodyStillBlocked, CustodyRepaired,
    ReauthOk, ReauthFailed, ReauthBanner, SetupBanner,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translation_completeness_all_locales() {
        let issues = completeness_report();
        assert!(
            issues.is_empty(),
            "translation gaps:\n{}",
            issues.join("\n")
        );
    }

    #[test]
    fn lang_parse_aliases() {
        assert_eq!(Lang::parse("ja-JP"), Lang::JaJp);
        assert_eq!(Lang::parse("zh-Hans"), Lang::ZhHans);
        assert_eq!(Lang::parse("ru_RU"), Lang::RuRu);
        assert_eq!(Lang::parse("en"), Lang::EnUs);
        assert_eq!(Lang::parse("xx"), Lang::EnUs);
        assert_eq!(Lang::parse("ja_JP.UTF-8"), Lang::JaJp);
        assert_eq!(Lang::parse("zh_CN.UTF-8"), Lang::ZhHans);
        assert_eq!(Lang::parse("ru_RU.UTF-8"), Lang::RuRu);
        assert_eq!(Lang::parse("ru_RU@euro"), Lang::RuRu);
        assert_eq!(Lang::parse("en_US.UTF-8"), Lang::EnUs);
    }

    #[test]
    fn placeholder_parser_finds_named_slots_only() {
        assert_eq!(
            placeholders("{n} of {total} {not a slot}"),
            vec!["n", "total"]
        );
        assert!(placeholders("no slots").is_empty());
    }

    #[test]
    fn transfers_copy_does_not_promise_lan() {
        for lang in Lang::ALL {
            let s = t(lang, Msg::TransfersNoLanPromise).to_lowercase();
            assert!(
                !s.contains("coming soon") && !s.contains("скоро") && !s.contains("即将"),
                "must not tease future LAN: {s}"
            );
        }
    }

    #[test]
    fn non_english_locales_are_actually_translated() {
        for lang in [Lang::JaJp, Lang::ZhHans, Lang::RuRu] {
            let same = Msg::ALL
                .iter()
                .filter(|m| t(lang, **m) == t(Lang::EnUs, **m))
                .count();
            // A few technical tokens (OwnMesh, MCP URL, ASCII) may match.
            assert!(same <= 8, "{}: {same} untranslated messages", lang.bcp47());
        }
    }
}
