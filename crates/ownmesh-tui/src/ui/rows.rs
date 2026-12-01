//! Per-row rendering: one-line summaries for the master list, blocks for
//! the detail pane. Every value shown here is already a `SafeText`.

use crate::i18n::{t, Lang, Msg};
use crate::model::{
    human_bytes, utc_timestamp, ApprovalRow, ApprovalStatus, CheckLevel, CheckRow, DeviceRow,
    SessionRow, TransferRow, WorkspaceRow,
};
use crate::sanitize::SafeText;
use crate::theme::Theme;
use crate::widgets::{keycap, Badge, Block, Tone};
use crate::width::{display_width, pad_to_width};
use ratatui::text::{Line, Span};

/// Rendering context shared by all rows.
pub(super) struct Ctx<'a> {
    pub lang: Lang,
    pub theme: &'a Theme,
    pub local_device: Option<&'a str>,
    pub can_decide: bool,
}

impl Ctx<'_> {
    fn field(&self, msg: Msg, value: &str) -> Block {
        Block::Field(
            t(self.lang, msg).to_owned(),
            Line::styled(value.to_owned(), self.theme.text),
        )
    }

    fn opt(&self, value: Option<&SafeText>) -> String {
        value.filter(|v| !v.is_empty()).map_or_else(
            || t(self.lang, Msg::ValueNone).to_owned(),
            |v| v.as_str().to_owned(),
        )
    }

    fn none(&self) -> String {
        t(self.lang, Msg::ValueNone).to_owned()
    }

    /// `label` padded to the widest of `labels`, so badges line up.
    fn badge(&self, label: &str, labels: &[Msg], tone: Tone) -> Span<'static> {
        let cols = labels
            .iter()
            .map(|msg| display_width(t(self.lang, *msg)))
            .max()
            .unwrap_or(0);
        let label = pad_to_width(label, cols.max(display_width(label)), "");
        Badge::new(&label, tone).span(self.theme)
    }

    fn quiet(&self, text: &str) -> Span<'static> {
        Span::styled(
            format!("{}{text}", self.theme.glyphs.separator),
            self.theme.muted,
        )
    }
}

pub(super) trait RowView {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static>;
    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block>;
}

fn time(ctx: &Ctx<'_>, secs: Option<i64>) -> String {
    secs.map_or_else(|| ctx.none(), utc_timestamp)
}

const APPROVAL_STATES: [Msg; 4] = [
    Msg::StatusPending,
    Msg::StatusApproved,
    Msg::StatusDenied,
    Msg::StatusExpired,
];

fn approval_state(ctx: &Ctx<'_>, row: &ApprovalRow) -> (&'static str, Tone) {
    match row.status {
        ApprovalStatus::Pending => (t(ctx.lang, Msg::StatusPending), Tone::Warn),
        ApprovalStatus::Approved => (t(ctx.lang, Msg::StatusApproved), Tone::Ok),
        ApprovalStatus::Denied => (t(ctx.lang, Msg::StatusDenied), Tone::Err),
        ApprovalStatus::Expired => (t(ctx.lang, Msg::StatusExpired), Tone::Muted),
        ApprovalStatus::Other => ("", Tone::Muted),
    }
}

fn approval_badge(ctx: &Ctx<'_>, row: &ApprovalRow) -> Span<'static> {
    let (label, tone) = approval_state(ctx, row);
    let label = if label.is_empty() {
        row.state.as_str()
    } else {
        label
    };
    ctx.badge(label, &APPROVAL_STATES, tone)
}

fn approval_detail_badge(ctx: &Ctx<'_>, row: &ApprovalRow) -> Span<'static> {
    let (label, tone) = approval_state(ctx, row);
    let label = if label.is_empty() {
        row.state.as_str()
    } else {
        label
    };
    Badge::new(label, tone).span(ctx.theme)
}

impl RowView for ApprovalRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        Line::from(vec![
            approval_badge(ctx, self),
            Span::styled(format!("  {}", self.capability), ctx.theme.text),
            ctx.quiet(self.id.as_str()),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block> {
        // `a` / `d` only act on a fresh pending request with a usable exact id.
        let actions = if ctx.can_decide
            && self.status == ApprovalStatus::Pending
            && self.exact_id.is_some()
        {
            let gap = if ctx.theme.is_tonal() { "" } else { " " };
            Line::from(vec![
                keycap(ctx.theme, "a"),
                Span::styled(
                    format!("{gap}{}", t(ctx.lang, Msg::HintApprove)),
                    ctx.theme.ok,
                ),
                Span::raw("  "),
                keycap(ctx.theme, "d"),
                Span::styled(
                    format!("{gap}{}", t(ctx.lang, Msg::HintDeny)),
                    ctx.theme.err,
                ),
            ])
        } else {
            Line::default()
        };
        let mut blocks = vec![
            Block::Split(Line::from(approval_detail_badge(ctx, self)), actions),
            Block::Gap,
            Block::Text(Line::styled(self.capability.to_string(), ctx.theme.title)),
            Block::Gap,
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldState, self.state.as_str()),
            ctx.field(Msg::FieldReason, &ctx.opt(Some(&self.reason))),
            ctx.field(Msg::FieldRequester, &ctx.opt(Some(&self.requester))),
            ctx.field(Msg::FieldCreated, &time(ctx, self.created_at)),
            ctx.field(Msg::FieldDecided, &time(ctx, self.decided_at)),
            ctx.field(Msg::FieldExpires, &time(ctx, self.expires_at)),
            ctx.field(Msg::FieldRule, &ctx.opt(self.rule.as_ref())),
        ];
        if self.exact_id.is_none() {
            blocks.extend([
                Block::Gap,
                Block::Note(Tone::Err, t(ctx.lang, Msg::ApprovalsIdUnsafe).to_owned()),
            ]);
        }
        blocks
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
            Span::styled(format!("  {}", ctx.opt(self.name.as_ref())), ctx.theme.text),
            ctx.quiet(self.id.as_str()),
        ];
        if ctx.local_device == Some(self.id.as_str()) {
            spans.push(Span::styled(
                format!("  {}", t(ctx.lang, Msg::DevicesThisDevice)),
                ctx.theme.accent,
            ));
        }
        Line::from(spans)
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block> {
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
            ctx.quiet(self.root.as_str()),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block> {
        vec![
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldLabel, &ctx.opt(self.label.as_ref())),
            ctx.field(Msg::FieldRoot, self.root.as_str()),
            ctx.field(
                Msg::FieldGeneration,
                &self
                    .generation
                    .map_or_else(|| ctx.none(), |g| g.to_string()),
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
            Span::styled(format!("  {title}"), ctx.theme.text),
            ctx.quiet(self.kind.as_str()),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block> {
        let times = ctx.theme.glyphs.times;
        vec![
            ctx.field(Msg::FieldId, self.id.as_str()),
            ctx.field(Msg::FieldTitle, &ctx.opt(Some(&self.title))),
            ctx.field(Msg::FieldKind, self.kind.as_str()),
            ctx.field(Msg::FieldState, self.state.as_str()),
            ctx.field(
                Msg::FieldSize,
                &self
                    .size
                    .map_or_else(|| ctx.none(), |(cols, rows)| format!("{cols}{times}{rows}")),
            ),
            ctx.field(Msg::FieldDirectory, &ctx.opt(self.cwd.as_ref())),
            ctx.field(Msg::FieldWorkspace, &ctx.opt(self.workspace.as_ref())),
            ctx.field(
                Msg::FieldPid,
                &self.host_pid.map_or_else(|| ctx.none(), |p| p.to_string()),
            ),
        ]
    }
}

/// Whole percent received, when the size is known.
fn percent(row: &TransferRow) -> Option<u64> {
    row.size_bytes
        .filter(|size| *size > 0)
        .map(|size| row.received.min(size).saturating_mul(100) / size)
}

impl RowView for TransferRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        let state = ctx.opt(self.state.as_ref());
        let mut spans = vec![
            Badge::new(&state, Tone::Muted).span(ctx.theme),
            Span::styled(format!("  {}", self.plan_id), ctx.theme.text),
        ];
        if let Some(size) = self.size_bytes {
            spans.push(ctx.quiet(&human_bytes(size)));
        }
        if let Some(percent) = percent(self) {
            spans.push(ctx.quiet(&format!("{percent}%")));
        }
        Line::from(spans)
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block> {
        let state = ctx.opt(self.state.as_ref());
        let mut blocks = vec![
            Block::Text(Line::from(Badge::new(&state, Tone::Muted).span(ctx.theme))),
            Block::Gap,
        ];
        if let (Some(size), Some(percent)) = (self.size_bytes, percent(self)) {
            let caption = format!(
                "{percent}%  {} / {}",
                human_bytes(self.received.min(size)),
                human_bytes(size)
            );
            blocks.extend([
                Block::Meter {
                    done: self.received,
                    total: size,
                    caption: Some(caption),
                },
                Block::Gap,
            ]);
        }
        blocks.extend([
            ctx.field(Msg::FieldId, self.plan_id.as_str()),
            ctx.field(Msg::FieldSource, self.source.as_str()),
            ctx.field(Msg::FieldDestination, self.destination.as_str()),
            ctx.field(
                Msg::FieldBytes,
                &self.size_bytes.map_or_else(|| ctx.none(), human_bytes),
            ),
            ctx.field(Msg::FieldReceived, &human_bytes(self.received)),
            ctx.field(Msg::FieldDigest, &ctx.opt(self.sha256.as_ref())),
        ]);
        blocks
    }
}

const CHECK_LEVELS: [Msg; 3] = [Msg::CheckPass, Msg::CheckWarn, Msg::CheckFail];

pub(super) fn check_tone(level: CheckLevel) -> Tone {
    match level {
        CheckLevel::Pass => Tone::Ok,
        CheckLevel::Warn => Tone::Warn,
        CheckLevel::Fail => Tone::Err,
    }
}

fn check_badge(ctx: &Ctx<'_>, level: CheckLevel) -> Span<'static> {
    let msg = match level {
        CheckLevel::Pass => Msg::CheckPass,
        CheckLevel::Warn => Msg::CheckWarn,
        CheckLevel::Fail => Msg::CheckFail,
    };
    ctx.badge(t(ctx.lang, msg), &CHECK_LEVELS, check_tone(level))
}

impl RowView for CheckRow {
    fn summary(&self, ctx: &Ctx<'_>) -> Line<'static> {
        Line::from(vec![
            check_badge(ctx, self.level),
            Span::styled(format!("  {}", self.id), ctx.theme.text),
            ctx.quiet(self.message.as_str()),
        ])
    }

    fn detail(&self, ctx: &Ctx<'_>) -> Vec<Block> {
        let mut blocks = vec![
            Block::Text(Line::from(check_badge(ctx, self.level))),
            Block::Gap,
            Block::Text(Line::styled(self.message.to_string(), ctx.theme.title)),
            Block::Gap,
            ctx.field(Msg::FieldId, self.id.as_str()),
        ];
        match self.detail.as_ref().filter(|d| !d.is_empty()) {
            Some(detail) => blocks.extend([Block::Gap, Block::Inset(detail.to_string())]),
            None => blocks.push(ctx.field(Msg::FieldDetail, &ctx.none())),
        }
        blocks
    }
}
