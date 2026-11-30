//! Per-row rendering: one-line summaries for the master list, field lists
//! for the detail pane. Every value shown here is already a `SafeText`.

use super::chrome::field_line;
use crate::i18n::{t, Lang, Msg};
use crate::model::{
    human_bytes, utc_timestamp, ApprovalRow, ApprovalStatus, CheckLevel, CheckRow, DeviceRow,
    SessionRow, TransferRow, WorkspaceRow,
};
use crate::sanitize::SafeText;
use crate::theme::Theme;
use crate::widgets::{Badge, Tone};
use ratatui::text::{Line, Span};

/// Label column width in detail panes.
const LABEL_COLS: usize = 14;

/// Rendering context shared by all rows.
pub(super) struct Ctx<'a> {
    pub lang: Lang,
    pub theme: &'a Theme,
    pub local_device: Option<&'a str>,
}

impl Ctx<'_> {
    fn field(&self, msg: Msg, value: &str) -> Line<'static> {
        field_line(self.theme, t(self.lang, msg), value, LABEL_COLS)
    }

    fn opt(&self, value: Option<&SafeText>) -> String {
        value.filter(|v| !v.is_empty()).map_or_else(
            || t(self.lang, Msg::ValueNone).to_owned(),
            |v| v.as_str().to_owned(),
        )
    }
}

pub(super) trait RowView {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static>;
    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>>;
}

fn time(ctx: &Ctx<'_>, secs: Option<i64>) -> String {
    secs.map_or_else(|| t(ctx.lang, Msg::ValueNone).to_owned(), utc_timestamp)
}

fn approval_badge(ctx: &Ctx<'_>, row: &ApprovalRow) -> Span<'static> {
    let (label, tone) = match row.status {
        ApprovalStatus::Pending => (t(ctx.lang, Msg::StatusPending), Tone::Warn),
        ApprovalStatus::Approved => (t(ctx.lang, Msg::StatusApproved), Tone::Ok),
        ApprovalStatus::Denied => (t(ctx.lang, Msg::StatusDenied), Tone::Err),
        ApprovalStatus::Expired => (t(ctx.lang, Msg::StatusExpired), Tone::Muted),
        ApprovalStatus::Other => (row.state.as_str(), Tone::Muted),
    };
    Badge::new(label, tone).span(ctx.theme)
}

impl RowView for ApprovalRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        Line::from(vec![
            approval_badge(ctx, self),
            Span::styled(format!(" {}", self.capability), ctx.theme.text),
            Span::styled(
                format!("{}{}", ctx.theme.glyphs.separator, self.id),
                ctx.theme.muted,
            ),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>> {
        let mut lines = vec![
            Line::from(approval_badge(ctx, self)),
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldCapability, self.capability.as_str()),
            ctx.field(Msg::FieldState, self.state.as_str()),
            ctx.field(Msg::FieldReason, &ctx.opt(Some(&self.reason))),
            ctx.field(Msg::FieldRequester, &ctx.opt(Some(&self.requester))),
            ctx.field(Msg::FieldCreated, &time(ctx, self.created_at)),
            ctx.field(Msg::FieldDecided, &time(ctx, self.decided_at)),
            ctx.field(Msg::FieldExpires, &time(ctx, self.expires_at)),
            ctx.field(Msg::FieldRule, &ctx.opt(self.rule.as_ref())),
        ];
        if self.exact_id.is_none() {
            lines.push(Line::styled(
                t(ctx.lang, Msg::ApprovalsIdUnsafe),
                ctx.theme.err,
            ));
        }
        lines
    }
}

impl RowView for DeviceRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        let online = self
            .connection
            .as_ref()
            .is_some_and(|c| matches!(c.as_str(), "online" | "connected"));
        let mut spans = vec![
            Badge::new(
                self.connection.as_ref().map_or("?", SafeText::as_str),
                if online { Tone::Ok } else { Tone::Muted },
            )
            .span(ctx.theme),
            Span::styled(format!(" {}", ctx.opt(self.name.as_ref())), ctx.theme.text),
            Span::styled(
                format!("{}{}", ctx.theme.glyphs.separator, self.id),
                ctx.theme.muted,
            ),
        ];
        if ctx.local_device == Some(self.id.as_str()) {
            spans.push(Span::styled(
                format!("  ({})", t(ctx.lang, Msg::DevicesThisDevice)),
                ctx.theme.accent,
            ));
        }
        Line::from(spans)
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>> {
        vec![
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldName, &ctx.opt(self.name.as_ref())),
            ctx.field(Msg::FieldEnrollment, &ctx.opt(self.enrollment.as_ref())),
            ctx.field(Msg::FieldConnection, &ctx.opt(self.connection.as_ref())),
            ctx.field(Msg::FieldVersion, &ctx.opt(self.version.as_ref())),
            ctx.field(Msg::FieldLastSeen, &ctx.opt(self.last_seen.as_ref())),
        ]
    }
}

impl RowView for WorkspaceRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        let name = self
            .label
            .as_ref()
            .filter(|l| !l.is_empty())
            .unwrap_or(&self.id);
        Line::from(vec![
            Span::styled(name.as_str().to_owned(), ctx.theme.text),
            Span::styled(
                format!("{}{}", ctx.theme.glyphs.separator, self.root),
                ctx.theme.muted,
            ),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>> {
        vec![
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldLabel, &ctx.opt(self.label.as_ref())),
            ctx.field(Msg::FieldRoot, self.root.as_str()),
            ctx.field(
                Msg::FieldGeneration,
                &self
                    .generation
                    .map_or_else(|| t(ctx.lang, Msg::ValueNone).to_owned(), |g| g.to_string()),
            ),
        ]
    }
}

impl RowView for SessionRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        let running = matches!(self.state.as_str(), "running" | "starting");
        let title = if self.title.is_empty() {
            &self.id
        } else {
            &self.title
        };
        Line::from(vec![
            Badge::new(
                self.state.as_str(),
                if running { Tone::Ok } else { Tone::Muted },
            )
            .span(ctx.theme),
            Span::styled(format!(" {title}"), ctx.theme.text),
            Span::styled(
                format!("{}{}", ctx.theme.glyphs.separator, self.kind),
                ctx.theme.muted,
            ),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>> {
        let none = || t(ctx.lang, Msg::ValueNone).to_owned();
        vec![
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldTitle, &ctx.opt(Some(&self.title))),
            ctx.field(Msg::FieldKind, self.kind.as_str()),
            ctx.field(Msg::FieldState, self.state.as_str()),
            ctx.field(
                Msg::FieldSize,
                &self
                    .size
                    .map_or_else(none, |(cols, rows)| format!("{cols}×{rows}")),
            ),
            ctx.field(Msg::FieldDirectory, &ctx.opt(self.cwd.as_ref())),
            ctx.field(Msg::FieldWorkspace, &ctx.opt(self.workspace.as_ref())),
            ctx.field(
                Msg::FieldPid,
                &self.host_pid.map_or_else(none, |p| p.to_string()),
            ),
        ]
    }
}

impl RowView for TransferRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        let state = ctx.opt(self.state.as_ref());
        let size = self.size_bytes.map(human_bytes).unwrap_or_default();
        Line::from(vec![
            Badge::new(&state, Tone::Muted).span(ctx.theme),
            Span::styled(format!(" {}", self.plan_id), ctx.theme.text),
            Span::styled(
                format!("{}{size}", ctx.theme.glyphs.separator),
                ctx.theme.muted,
            ),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>> {
        let none = || t(ctx.lang, Msg::ValueNone).to_owned();
        vec![
            ctx.field(Msg::FieldId, self.plan_id.as_str()),
            ctx.field(Msg::FieldState, &ctx.opt(self.state.as_ref())),
            ctx.field(Msg::FieldSource, self.source.as_str()),
            ctx.field(Msg::FieldDestination, self.destination.as_str()),
            ctx.field(
                Msg::FieldBytes,
                &self.size_bytes.map_or_else(none, human_bytes),
            ),
            ctx.field(Msg::FieldReceived, &human_bytes(self.received)),
            ctx.field(Msg::FieldDigest, &ctx.opt(self.sha256.as_ref())),
        ]
    }
}

pub(super) fn check_badge(ctx: &Ctx<'_>, level: CheckLevel) -> Span<'static> {
    let (msg, tone) = match level {
        CheckLevel::Pass => (Msg::CheckPass, Tone::Ok),
        CheckLevel::Warn => (Msg::CheckWarn, Tone::Warn),
        CheckLevel::Fail => (Msg::CheckFail, Tone::Err),
    };
    Badge::new(t(ctx.lang, msg), tone).span(ctx.theme)
}

impl RowView for CheckRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        Line::from(vec![
            check_badge(ctx, self.level),
            Span::styled(format!(" {}", self.id), ctx.theme.text),
            Span::styled(
                format!("{}{}", ctx.theme.glyphs.separator, self.message),
                ctx.theme.muted,
            ),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Line<'static>> {
        vec![
            Line::from(check_badge(ctx, self.level)),
            ctx.field(Msg::FieldId, self.id.as_str()),
            Line::styled(self.message.as_str().to_owned(), ctx.theme.text),
            ctx.field(Msg::FieldDetail, &ctx.opt(self.detail.as_ref())),
        ]
    }
}
