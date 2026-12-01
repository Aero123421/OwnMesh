//! Single-exit rendering for CLI commands.
//!
//! A command body returns `Result<CommandOutput, CliError>` and
//! [`finish`] prints exactly one result: one JSON object on stdout under
//! `--json`, or human text otherwise (errors on stderr). Human output honors
//! `NO_COLOR` / `CLICOLOR_FORCE` and only colors a terminal. Every cell or
//! value that can come from outside the process is sanitized
//! ([`ownmesh_client::SanitizedLine`]) before it reaches the terminal.

use crate::cli::Cli;
use crate::commands::fail::{code_for, fail};
use ownmesh_client::SanitizedLine;
use ownmesh_domain::ExitCode;
use serde_json::{json, Value};
use std::io::IsTerminal;

/// Bytes kept from one untrusted value in human output.
const MAX_CELL_BYTES: usize = 256;

/// Sanitize one untrusted value for a single terminal line.
#[must_use]
pub fn safe(raw: &str) -> String {
    SanitizedLine::new(raw, MAX_CELL_BYTES).into_string()
}

/// Terminal styling decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    color: bool,
}

impl Style {
    /// `NO_COLOR` (non-empty) disables color; `CLICOLOR_FORCE` (not `0`)
    /// forces it; otherwise color only when stdout is a terminal.
    #[must_use]
    pub fn detect() -> Self {
        Self::from_env(
            std::env::var_os("NO_COLOR").as_deref(),
            std::env::var_os("CLICOLOR_FORCE").as_deref(),
            std::io::stdout().is_terminal(),
        )
    }

    fn from_env(
        no_color: Option<&std::ffi::OsStr>,
        force: Option<&std::ffi::OsStr>,
        tty: bool,
    ) -> Self {
        let color = if no_color.is_some_and(|v| !v.is_empty()) {
            false
        } else if force.is_some_and(|v| !v.is_empty() && v != "0") {
            true
        } else {
            tty
        };
        Self { color }
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\u{1b}[{code}m{text}\u{1b}[0m")
        } else {
            text.to_owned()
        }
    }

    /// Bold text.
    #[must_use]
    pub fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    /// Green (success) text.
    #[must_use]
    pub fn ok(self, text: &str) -> String {
        self.paint("32", text)
    }

    /// Yellow (warning) text.
    #[must_use]
    pub fn warn(self, text: &str) -> String {
        self.paint("33", text)
    }
}

fn width(text: &str) -> usize {
    text.chars().count()
}

/// Aligned table; every cell is sanitized on insertion.
#[derive(Debug, Clone)]
pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// Table with `headers`.
    #[must_use]
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|h| (*h).to_owned()).collect(),
            rows: Vec::new(),
        }
    }

    /// Append a row (untrusted values are sanitized here).
    pub fn row<S: AsRef<str>>(&mut self, cells: &[S]) {
        self.rows
            .push(cells.iter().map(|cell| safe(cell.as_ref())).collect());
    }

    /// Render with two-space column gaps; headers bold when colored.
    #[must_use]
    pub fn render(&self, style: Style) -> String {
        let mut widths: Vec<usize> = self.headers.iter().map(|h| width(h)).collect();
        for row in &self.rows {
            for (index, cell) in row.iter().enumerate() {
                if let Some(slot) = widths.get_mut(index) {
                    *slot = (*slot).max(width(cell));
                }
            }
        }
        let line = |cells: &[String], bold: bool| {
            let mut out = String::new();
            for (index, cell) in cells.iter().enumerate() {
                let pad = widths
                    .get(index)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(width(cell));
                let text = if bold { style.bold(cell) } else { cell.clone() };
                out.push_str(&text);
                if index + 1 < cells.len() {
                    out.push_str(&" ".repeat(pad + 2));
                }
            }
            out
        };
        let mut out = line(&self.headers, true);
        for row in &self.rows {
            out.push('\n');
            out.push_str(&line(row, false));
        }
        out
    }
}

/// Aligned `key: value` card with a title; values are sanitized.
#[derive(Debug, Clone)]
pub struct Card {
    title: String,
    rows: Vec<(String, String)>,
}

impl Card {
    /// Card titled `title`.
    #[must_use]
    pub fn new(title: &str) -> Self {
        Self {
            title: title.to_owned(),
            rows: Vec::new(),
        }
    }

    /// Append `key: value` (value sanitized).
    #[must_use]
    pub fn field(mut self, key: &str, value: impl AsRef<str>) -> Self {
        self.rows.push((key.to_owned(), safe(value.as_ref())));
        self
    }

    /// Render the card.
    #[must_use]
    pub fn render(&self, style: Style) -> String {
        let key_width = self.rows.iter().map(|(k, _)| width(k)).max().unwrap_or(0);
        let mut out = style.bold(&self.title);
        for (key, value) in &self.rows {
            let pad = key_width - width(key);
            out.push_str(&format!("\n  {key}:{} {value}", " ".repeat(pad)));
        }
        out
    }
}

/// Successful command result: the JSON payload plus its human rendering.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    json: Value,
    human: String,
}

impl CommandOutput {
    /// `json` is merged into `{"schema_version":1,"ok":true, ...}`.
    #[must_use]
    pub fn new(json: Value, human: impl Into<String>) -> Self {
        Self {
            json,
            human: human.into(),
        }
    }

    /// Human rendering (for assertions).
    #[cfg(test)]
    pub fn human_text(&self) -> &str {
        &self.human
    }
}

/// A command failure, printed once by [`finish`].
#[derive(Debug, Clone)]
pub struct CliError {
    code: String,
    message: String,
    hint: Option<String>,
    exit: ExitCode,
}

impl CliError {
    /// Failure with an explicit `OWNMESH_E_*` code.
    #[must_use]
    pub fn new(code: &str, message: impl Into<String>, exit: ExitCode) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            hint: None,
            exit,
        }
    }

    /// Usage/config failure.
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(
            code_for(ExitCode::UsageConfig),
            message,
            ExitCode::UsageConfig,
        )
    }

    /// Failure whose code derives from `exit`.
    #[must_use]
    pub fn exit(exit: ExitCode, message: impl Into<String>) -> Self {
        Self::new(code_for(exit), message, exit)
    }

    /// Attach a remediation hint.
    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// The exit status.
    #[cfg(test)]
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        self.exit
    }
}

/// Print `result` exactly once and map it to the dispatcher's return type.
pub fn finish(cli: &Cli, result: Result<CommandOutput, CliError>) -> Result<(), ExitCode> {
    match result {
        Ok(output) => {
            if cli.json {
                let mut envelope = json!({ "schema_version": 1, "ok": true });
                if let (Some(target), Value::Object(fields)) =
                    (envelope.as_object_mut(), output.json)
                {
                    for (key, value) in fields {
                        target.entry(key).or_insert(value);
                    }
                }
                println!("{envelope}");
            } else if !output.human.is_empty() {
                println!("{}", output.human);
            }
            Ok(())
        }
        Err(error) => Err(fail(
            cli,
            &error.code,
            safe(&error.message),
            error.hint.as_deref(),
            error.exit,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn color_detection_honors_no_color_and_force() {
        let tty = Style::from_env(None, None, true);
        assert!(tty.color);
        assert!(!Style::from_env(None, None, false).color);
        assert!(!Style::from_env(Some(OsStr::new("1")), Some(OsStr::new("1")), true).color);
        assert!(Style::from_env(Some(OsStr::new("")), Some(OsStr::new("1")), false).color);
        assert!(!Style::from_env(None, Some(OsStr::new("0")), false).color);
    }

    #[test]
    fn table_aligns_and_sanitizes_cells() {
        let mut table = Table::new(&["ID", "NAME"]);
        table.row(&["k1", "laptop\u{1b}[2J\u{202E}"]);
        table.row(&["key-22", "日本"]);
        let plain = Style::from_env(None, None, false);
        assert_eq!(
            table.render(plain),
            "ID      NAME\nk1      laptop\nkey-22  日本"
        );
    }

    #[test]
    fn card_aligns_keys_and_sanitizes_values() {
        let plain = Style::from_env(None, None, false);
        let card = Card::new("Sandbox")
            .field("tier", "full")
            .field("mechanism", "x\u{1b}]52;c;AA\u{7}y");
        assert_eq!(
            card.render(plain),
            "Sandbox\n  tier:      full\n  mechanism: xy"
        );
    }
}
