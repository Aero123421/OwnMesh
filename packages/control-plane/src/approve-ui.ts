import { authMessages, type AuthLocale, type AuthMessages } from "./auth-i18n.ts";
import { htmlPage } from "./auth-ui.ts";
import { html, revealInvisible, type SafeHtml } from "./html-safe.ts";
import type { McpOperationRecord } from "./store.ts";

/**
 * `/approve` pages (#355, NOTIF-INV-6). Every operation renders in two zones:
 * Zone 1 holds facts the control plane recorded (risk, tool, device,
 * workspace, expiry, payload hash); Zone 2 quarantines text the AI client
 * supplied, with invisible characters shown as `\u{...}` and the raw action
 * collapsed. The inbox registers its service worker, and the single-operation
 * page supports inline passkey step-up.
 */

export type ApprovalRisk = "critical" | "high" | "medium" | "low";

export type ApprovalView = {
  op: McpOperationRecord;
  risk: ApprovalRisk;
  /** Display name of the device record, when one exists. */
  deviceName?: string;
  targetPreview: Record<string, unknown> | null;
  /** When this decision expires: the earlier of operation expiry and transaction expiry. */
  expiresMs: number;
};

type ApproveText = AuthMessages["approve"];

function untrusted(value: string): string {
  return revealInvisible(value);
}

function expiry(t: ApproveText, expiresMs: number, nowMs: number): string {
  const iso = new Date(expiresMs).toISOString();
  const minutes = Math.floor((expiresMs - nowMs) / 60_000);
  return expiresMs > nowMs ? t.expiresIn(iso, Math.max(0, minutes)) : t.expired(iso);
}

/** Zone 1 and Zone 2 for one operation. `key` keeps heading ids unique on batch pages. */
export function approvalZones(locale: AuthLocale, view: ApprovalView, key: string, nowMs = Date.now()): SafeHtml {
  const all = authMessages(locale);
  const t = all.approve;
  const none = all.common.notRecorded;
  const { op } = view;
  return html`<section class="zone zone-verified" aria-labelledby="zv-${key}">
<h2 class="zone-title" id="zv-${key}">${t.zone1Title}</h2>
<p class="zone-hint">${t.zone1Hint}</p>
<p><span class="risk risk-${view.risk}">${t.risk}: ${t.riskLevel[view.risk]}</span></p>
<dl class="meta">
<dt>${t.operation}</dt><dd><code>${op.operation_id}</code></dd>
<dt>${t.tool}</dt><dd><code>${op.tool}</code></dd>
<dt>${t.device}</dt><dd>${view.deviceName ? html`${revealInvisible(view.deviceName)} ` : ""}<code>${op.device_id || none}</code></dd>
<dt>${t.client}</dt><dd>${none}</dd>
<dt>${t.workspace}</dt><dd>${op.workspace_id ? html`<code>${op.workspace_id}</code>` : none}</dd>
<dt>${t.expires}</dt><dd>${expiry(t, view.expiresMs, nowMs)}</dd>
<dt>${t.payloadHash}</dt><dd class="hash">${op.payload_hash || none}</dd>
</dl>
</section>
<section class="zone zone-untrusted" aria-labelledby="zu-${key}">
<h2 class="zone-title" id="zu-${key}">${t.zone2Title}</h2>
<p class="zone-hint">${t.zone2Hint}</p>
<h3>${t.summary}</h3>
<p class="untrusted-text">${op.summary ? untrusted(op.summary) : t.noDescription}</p>
${view.targetPreview ? html`<h3>${t.localTarget}</h3><pre tabindex="0">${untrusted(JSON.stringify(view.targetPreview, null, 2))}</pre>` : ""}
<details><summary>${t.rawAction}</summary><pre tabindex="0">${untrusted(op.action ? JSON.stringify(op.action, null, 2) : "{}")}</pre></details>
</section>`;
}

export function singleApprovalPage(
  locale: AuthLocale,
  issuer: string,
  view: ApprovalView,
  form: { transactionId: string; csrf: string; fresh: boolean; notificationTag?: string },
): Response {
  const t = authMessages(locale).approve;
  const target = `/approve?operation_id=${encodeURIComponent(view.op.operation_id)}`;
  const body = html`${approvalZones(locale, view, "op")}
${form.fresh ? "" : html`<p class="note">${t.previewNote}</p>`}
<form method="post" action="${target}" data-passkey-form data-mode="authenticate" data-endpoint="/auth/passkey" data-fields="return_to" data-after="submit"${form.fresh ? html` data-fresh="1"` : ""}>
<input type="hidden" name="return_to" value="${target}">
<input type="hidden" name="transaction_id" value="${form.transactionId}">
<input type="hidden" name="csrf_token" value="${form.csrf}">
<input type="hidden" name="operation_id" value="${view.op.operation_id}">
<div class="actions"><button class="primary" name="decision" value="approve" type="submit">${t.approve}</button><button class="danger" name="decision" value="deny" type="submit">${t.deny}</button></div>
</form>
<p class="status" role="status" aria-live="polite" data-status></p>
<p class="note">${t.singleNote}</p>`;
  return htmlPage({
    locale,
    title: t.singleTitle,
    eyebrow: t.eyebrow,
    heading: t.singleHeading,
    intro: t.singleIntro,
    body,
    footer: new URL(issuer).host,
    script: "passkey",
    pwa: true,
    data: form.notificationTag ? { notificationTag: form.notificationTag } : {},
  });
}

export type InboxRow = { op: McpOperationRecord; risk: ApprovalRisk; selectable: boolean };

/**
 * `limit` is the store's inbox bound: a full page means older undecided
 * operations may exist, and deny-all covers only what the server lists.
 */
export function approvalInboxPage(
  locale: AuthLocale,
  issuer: string,
  rows: InboxRow[],
  csrf: { token: string; header: string },
  limit: number,
): Response {
  const t = authMessages(locale).approve;
  const items = rows.map((row, index) => html`<div class="op-row">
<input type="checkbox" id="op-${index}" name="ids" value="${row.op.operation_id}"${row.selectable ? "" : " disabled"}>
<div class="op-main"><label for="op-${index}">
<span class="risk risk-${row.risk}">${t.riskLevel[row.risk]}</span> <code>${row.op.tool}</code> <code>${row.op.operation_id}</code>
</label><span class="hint">${t.device}: <code>${row.op.device_id || "-"}</code></span>
${row.selectable ? "" : html`<span class="hint">${t.missingHash}</span>`}
<a href="/approve?operation_id=${encodeURIComponent(row.op.operation_id)}"
 aria-label="${t.detailsLink} ${row.op.operation_id}">${t.detailsLink}</a></div></div>`);
  const disabled = rows.length ? "" : " disabled";
  const limited = rows.length >= limit ? html`<p class="note">${t.listLimited(limit)}</p>` : "";
  const body = html`<form method="get" action="/approve"><fieldset class="ops"><legend>${t.listLegend}</legend>
${rows.length ? items : html`<p class="note">${t.listEmpty}</p>`}
</fieldset>${limited}<div class="actions"><button class="primary" type="submit"${disabled}>${t.reviewSelected}</button></div></form>
${rows.length ? html`<details><summary>${t.denyAll}</summary>
<form method="post" action="/approve"><input type="hidden" name="csrf_token" value="${csrf.token}"><input type="hidden" name="decision" value="deny_all">
<p>${t.confirmDenyAll(rows.length)}</p>${limited}<div class="actions"><button class="danger" type="submit">${t.confirmDenial}</button></div></form></details>` : ""}
<p class="note">${t.listNote}</p>`;
  return htmlPage(
    {
      locale, title: t.listTitle, eyebrow: t.eyebrow, heading: t.listHeading, intro: t.listIntro,
      body, footer: new URL(issuer).host, script: "script", pwa: true, data: { approvalApp: true },
    },
    { headers: { "set-cookie": csrf.header } },
  );
}

export function batchApprovalPage(
  locale: AuthLocale,
  issuer: string,
  items: Array<{ view: ApprovalView; transactionId: string }>,
  csrf: string,
  action: string,
): Response {
  const t = authMessages(locale).approve;
  const body = html`<form method="post" action="${action}"><input type="hidden" name="csrf_token" value="${csrf}">
<ol class="batch">${items.map((item, index) => html`<li>${approvalZones(locale, item.view, String(index))}<input type="hidden" name="transaction_id" value="${item.transactionId}"></li>`)}</ol>
<p class="note">${t.batchNote}</p>
<div class="actions"><button class="primary" name="decision" value="approve" type="submit">${t.approveAll}</button><button class="danger" name="decision" value="deny" type="submit">${t.denyAllSelected}</button></div>
</form>`;
  return htmlPage({ locale, title: t.batchTitle, eyebrow: t.eyebrow, heading: t.batchHeading, intro: t.batchIntro, body, footer: new URL(issuer).host });
}

export type DecisionRow = { operation_id: string; ok: boolean; error?: string };

/** Outcome of one decision, a batch, or deny-all; the device result stays authoritative. */
export function approvalResultPage(
  locale: AuthLocale,
  result:
    | { kind: "single"; decision: "approve" | "deny"; operationId: string; status: string }
    | { kind: "batch"; decision: "approve" | "deny"; rows: DecisionRow[] }
    | { kind: "deny_all"; rows: DecisionRow[]; remaining: number; limit: number },
): Response {
  const all = authMessages(locale);
  const t = all.approve;
  const footer = all.common.closeTab;
  if (result.kind === "single") {
    const body = html`<dl class="meta"><dt>${t.operation}</dt><dd><code>${result.operationId}</code></dd><dt>${t.status}</dt><dd><code>${result.status}</code></dd></dl><p class="note">${t.resultNote}</p>`;
    const heading = result.decision === "approve" ? t.approvedHeading : t.deniedHeading;
    return htmlPage({ locale, title: t.resultTitle, eyebrow: t.eyebrow, heading, intro: t.resultIntro, body, footer });
  }
  const success = result.kind === "deny_all" ? t.rowDenied : t.rowDelivered;
  const list = html`<ul class="results">${result.rows.map((row) => html`<li><code>${row.operation_id}</code> — ${row.ok ? success : row.error || t.rowFailed}</li>`)}</ul>`;
  if (result.kind === "deny_all") {
    // Scope and leftovers are stated explicitly: deny-all handles at most one
    // inbox page per request, and a failed row is never reported as denied.
    const denied = result.rows.filter((row) => row.ok).length;
    const partial = denied < result.rows.length;
    const remaining = result.remaining >= result.limit
      ? t.denyAllRemainingMany(result.limit)
      : result.remaining > 0 ? t.denyAllRemaining(result.remaining) : t.denyAllNoneRemaining;
    const back = result.remaining > 0 || partial ? html`<p><a href="/approve">${t.backToInbox}</a></p>` : "";
    const body = result.rows.length
      ? html`<p>${t.denyAllCount(denied, result.rows.length)}</p>${list}<p class="note">${remaining}</p>${back}`
      : html`<p class="note">${t.denyAllNone}</p>${result.remaining > 0 ? html`<p class="note">${remaining}</p>${back}` : ""}`;
    return htmlPage({
      locale,
      title: partial ? t.denyAllPartialTitle : t.denyAllTitle,
      eyebrow: t.eyebrow,
      heading: partial ? t.denyAllPartialHeading : t.denyAllHeading,
      intro: partial ? t.denyAllPartialIntro : t.denyAllIntro,
      body,
      footer,
    });
  }
  const allOk = result.rows.every((row) => row.ok);
  const heading = !allOk ? t.batchPartialHeading : result.decision === "approve" ? t.batchApprovedHeading : t.batchDeniedHeading;
  return htmlPage({
    locale,
    title: allOk ? t.batchOkTitle : t.batchPartialTitle,
    eyebrow: t.eyebrow,
    heading,
    intro: t.batchResultIntro,
    body: list,
    footer,
  });
}
