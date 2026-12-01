//! Ctrl+K command palette catalog and filtering (pure).

use crate::i18n::{t, Lang, Msg};
use crate::state::View;

/// What a palette entry does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Goto(View),
    Refresh,
    Approve,
    Deny,
    Reauthenticate,
    Connector,
    Wizard,
    Help,
    Quit,
}

const ACTIONS: [(Command, Msg, &str); 8] = [
    (Command::Refresh, Msg::CmdRefresh, "refresh reload r"),
    (Command::Approve, Msg::CmdApprove, "approve allow yes a"),
    (Command::Deny, Msg::CmdDeny, "deny reject no d"),
    (
        Command::Reauthenticate,
        Msg::CmdReauth,
        "login reauth sign in account",
    ),
    (
        Command::Connector,
        Msg::CmdConnector,
        "chatgpt connector mcp url",
    ),
    (Command::Wizard, Msg::CmdWizard, "wizard setup onboarding w"),
    (Command::Help, Msg::CmdHelp, "help keys f1 ?"),
    (Command::Quit, Msg::CmdQuit, "quit exit q"),
];

/// Display label for `command`.
#[must_use]
pub fn label(lang: Lang, command: Command) -> String {
    match command {
        Command::Goto(view) => format!("{} {}", t(lang, Msg::CmdGoto), t(lang, view.title())),
        other => ACTIONS
            .iter()
            .find(|(c, _, _)| *c == other)
            .map(|(_, msg, _)| t(lang, *msg).to_owned())
            .unwrap_or_default(),
    }
}

/// Title shown in the grouped palette: navigation entries sit under their
/// own heading, so they drop the "Go to" prefix that `label` keeps for search.
#[must_use]
pub fn title(lang: Lang, command: Command) -> String {
    match command {
        Command::Goto(view) => t(lang, view.title()).to_owned(),
        other => label(lang, other),
    }
}

/// The key that runs `command` outside the palette, when there is one.
#[must_use]
pub fn shortcut(command: Command) -> Option<&'static str> {
    const DIGITS: [&str; 10] = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"];
    match command {
        Command::Goto(view) => DIGITS.get(view.index()).copied(),
        Command::Refresh => Some("r"),
        Command::Approve => Some("a"),
        Command::Deny => Some("d"),
        Command::Wizard => Some("w"),
        Command::Help => Some("?"),
        Command::Quit => Some("q"),
        Command::Reauthenticate | Command::Connector => None,
    }
}

fn keywords(command: Command) -> &'static str {
    match command {
        Command::Goto(view) => view.keywords(),
        other => ACTIONS
            .iter()
            .find(|(c, _, _)| *c == other)
            .map_or("", |(_, _, words)| words),
    }
}

/// Every command in display order.
#[must_use]
pub fn all() -> Vec<Command> {
    View::ALL
        .iter()
        .map(|view| Command::Goto(*view))
        .chain(ACTIONS.iter().map(|(command, _, _)| *command))
        .collect()
}

/// Commands whose localized label, English keywords, or view name contain
/// `query` (Unicode case-insensitive, so Cyrillic labels match too).
#[must_use]
pub fn filter(lang: Lang, query: &str) -> Vec<Command> {
    let needle = query.trim().to_lowercase();
    all()
        .into_iter()
        .filter(|command| {
            needle.is_empty()
                || label(lang, *command).to_lowercase().contains(&needle)
                || keywords(*command).contains(needle.as_str())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_has_a_label_in_every_language() {
        for lang in Lang::ALL {
            for command in all() {
                assert!(!label(lang, command).trim().is_empty(), "{command:?}");
            }
        }
    }

    #[test]
    fn filter_matches_localized_labels_and_english_keywords() {
        assert_eq!(filter(Lang::EnUs, "").len(), all().len());
        assert!(filter(Lang::RuRu, "устрой").contains(&Command::Goto(View::Devices)));
        assert!(filter(Lang::JaJp, "approve").contains(&Command::Approve));
        assert!(filter(Lang::EnUs, "zzzz-no-match").is_empty());
    }

    #[test]
    fn grouped_titles_drop_the_goto_prefix_but_search_keeps_it() {
        let goto = Command::Goto(View::Devices);
        assert_eq!(title(Lang::JaJp, goto), t(Lang::JaJp, Msg::NavDevices));
        assert!(label(Lang::JaJp, goto).starts_with(t(Lang::JaJp, Msg::CmdGoto)));
        assert!(filter(Lang::EnUs, "go to").contains(&goto));
        assert_eq!(
            title(Lang::EnUs, Command::Quit),
            label(Lang::EnUs, Command::Quit)
        );
    }

    #[test]
    fn shortcuts_match_the_digit_keys() {
        for view in View::ALL {
            let key = shortcut(Command::Goto(view)).and_then(|k| k.chars().next());
            assert_eq!(key.and_then(View::from_digit), Some(view));
        }
        assert_eq!(shortcut(Command::Connector), None);
    }
}
