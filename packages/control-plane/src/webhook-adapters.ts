/**
 * Approval webhook payloads (#389).
 *
 * An `ApprovalNotice` is metadata only: ids, the tool name, a risk tier, a
 * short prefix of the server-computed payload hash, the expiry, and the
 * approval URL. It never carries raw LLM prose, tool arguments, or file
 * content, so a compromised chat channel learns nothing it could act on; the
 * approval itself still requires a Passkey on the Control Plane.
 *
 * Generic targets are signed per Standard Webhooks (HMAC-SHA256 over
 * `${id}.${timestamp}.${body}`, `webhook-signature: v1,<base64>`).
 */
import { mintApprovalUrl } from "./mcp.ts";
import { randomToken } from "./util.ts";
import { WEBHOOK_FETCH_REDIRECT, type WebhookAdapter } from "./webhook-ssrf.ts";

export type RiskTier = "read" | "write" | "exec" | "session" | "admin" | "transfer" | "unknown";

export type ApprovalNotice = {
  approval_id: string;
  node_id: string;
  tool_name: string;
  risk_tier: RiskTier;
  args_sha256_prefix: string;
  expires_at: string;
  approval_url: string;
};

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const TOOL_RE = /^[a-z][a-z0-9_]{0,63}$/;

function riskTier(tool: string): RiskTier {
  if (/^ownmesh_(policy|daemon|token|grants|request_approval)/.test(tool)) return "admin";
  if (tool.startsWith("ownmesh_transfer")) return "transfer";
  if (/^ownmesh_(command|run_|cancel)/.test(tool)) return "exec";
  if (tool.startsWith("ownmesh_session") || tool === "ownmesh_open_session") return "session";
  if (/^ownmesh_(fs_write|fs_delete|fs_patch|write_file|delete_file|workspace_(add|update|remove)|review_start)/.test(tool)) return "write";
  if (tool.startsWith("ownmesh_")) return "read";
  return "unknown";
}

/** Build the immutable, metadata-only notice for one approval_required operation. */
/** Same window Web Push uses when an operation carries no expiry. */
export const DEFAULT_NOTICE_WINDOW_MS = 15 * 60 * 1000;

export function buildApprovalNotice(
  op: { operation_id: string; device_id?: string | null; tool?: string | null; payload_hash?: string | null; expires_at?: string | null },
  issuer: string,
  nowMs = Date.now(),
): ApprovalNotice | null {
  if (!ID_RE.test(op.operation_id)) return null;
  const tool = typeof op.tool === "string" && TOOL_RE.test(op.tool) ? op.tool : "unknown";
  const hash = typeof op.payload_hash === "string" && /^[0-9a-f]{64}$/i.test(op.payload_hash)
    ? op.payload_hash.slice(0, 12).toLowerCase()
    : "";
  const expires = op.expires_at ? Date.parse(op.expires_at) : NaN;
  const approvalUrl = mintApprovalUrl(issuer, op.operation_id);
  if (!approvalUrl) return null;
  return {
    approval_id: op.operation_id,
    node_id: typeof op.device_id === "string" && ID_RE.test(op.device_id) ? op.device_id : "unknown",
    tool_name: tool,
    risk_tier: riskTier(tool),
    args_sha256_prefix: hash,
    expires_at: new Date(Number.isFinite(expires) ? expires : nowMs + DEFAULT_NOTICE_WINDOW_MS).toISOString(),
    approval_url: approvalUrl,
  };
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array | null {
  try {
    return Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/** Standard Webhooks secret: `whsec_<base64>`; any other string is used as raw bytes. */
function secretBytes(secret: string): Uint8Array {
  if (secret.startsWith("whsec_")) {
    const decoded = base64ToBytes(secret.slice("whsec_".length));
    if (decoded && decoded.length >= 16) return decoded;
  }
  return new TextEncoder().encode(secret);
}

/** `v1,<base64 HMAC-SHA256(secret, "${id}.${timestamp}.${body}")>` */
export async function signStandardWebhook(secret: string, id: string, timestamp: number, body: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", secretBytes(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${id}.${timestamp}.${body}`));
  return `v1,${bytesToBase64(new Uint8Array(mac))}`;
}

/** Strip CR/LF and other controls so header values cannot be split. */
export function headerSafe(value: string, max = 256): string {
  return value.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max);
}

/** Slack mrkdwn escaping (Slack requires only &, <, >). */
export function slackEscape(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function summaryLine(notice: ApprovalNotice): string {
  return `Approval required: ${notice.tool_name} on ${notice.node_id} (risk: ${notice.risk_tier})`;
}

export type WebhookSecrets = { secret?: string; previousSecret?: string };
export type WebhookRequest = { url: string; init: RequestInit };

function remainingSeconds(notice: ApprovalNotice, nowMs: number): number {
  const expiry = Date.parse(notice.expires_at);
  return Number.isFinite(expiry) ? Math.max(0, Math.floor((expiry - nowMs) / 1000)) : 0;
}

/** Build the outbound request for one adapter. Throws only on a missing required secret. */
export async function buildWebhookRequest(
  adapter: WebhookAdapter,
  url: string,
  notice: ApprovalNotice,
  secrets: WebhookSecrets,
  nowMs = Date.now(),
): Promise<WebhookRequest> {
  const base = { method: "POST", redirect: WEBHOOK_FETCH_REDIRECT } as const;
  const jsonHeaders = { "content-type": "application/json" };
  switch (adapter) {
    case "generic": {
      if (!secrets.secret) throw new Error("webhook_secret_required");
      const id = randomToken("msg_");
      const timestamp = Math.floor(nowMs / 1000);
      const body = JSON.stringify({ type: "approval.required", timestamp: new Date(nowMs).toISOString(), data: notice });
      const signatures = [await signStandardWebhook(secrets.secret, id, timestamp, body)];
      // Dual-key rotation: receivers holding either secret can verify.
      if (secrets.previousSecret) signatures.push(await signStandardWebhook(secrets.previousSecret, id, timestamp, body));
      return {
        url,
        init: {
          ...base,
          body,
          headers: { ...jsonHeaders, "webhook-id": id, "webhook-timestamp": String(timestamp), "webhook-signature": signatures.join(" ") },
        },
      };
    }
    case "ntfy": {
      const headers: Record<string, string> = {
        "content-type": "text/plain; charset=utf-8",
        title: headerSafe("OwnMesh approval required"),
        priority: "high",
        tags: "lock",
        click: headerSafe(notice.approval_url, 2048),
        // A `view` action only opens the URL; never an `http` action with tokens.
        actions: headerSafe(`view, Open Approval, ${notice.approval_url}, clear=true`, 2048),
      };
      if (secrets.secret) headers.authorization = `Bearer ${headerSafe(secrets.secret, 512)}`;
      return { url, init: { ...base, headers, body: summaryLine(notice) } };
    }
    case "slack": {
      const text = slackEscape(summaryLine(notice));
      const body = {
        text,
        blocks: [
          { type: "section", text: { type: "mrkdwn", text: `*${text}*\nExpires: ${slackEscape(notice.expires_at || "unknown")}` } },
          {
            type: "actions",
            elements: [{ type: "button", style: "primary", text: { type: "plain_text", text: "Review & Approve" }, url: notice.approval_url }],
          },
        ],
      };
      return { url, init: { ...base, headers: jsonHeaders, body: JSON.stringify(body) } };
    }
    case "discord": {
      const body = {
        content: "",
        allowed_mentions: { parse: [] },
        embeds: [{
          title: "OwnMesh approval required",
          url: notice.approval_url,
          description: summaryLine(notice),
          fields: [
            { name: "Tool", value: notice.tool_name, inline: true },
            { name: "Device", value: notice.node_id, inline: true },
            { name: "Args SHA-256", value: notice.args_sha256_prefix || "n/a", inline: true },
          ],
          ...(notice.expires_at ? { timestamp: notice.expires_at } : {}),
        }],
      };
      return { url, init: { ...base, headers: jsonHeaders, body: JSON.stringify(body) } };
    }
    case "pushover": {
      // Secret is "<application token>:<user key>".
      const [token, user] = (secrets.secret || "").split(":");
      if (!token || !user) throw new Error("webhook_secret_required");
      const body = new URLSearchParams({
        token,
        user,
        title: "OwnMesh approval required",
        message: summaryLine(notice),
        url: notice.approval_url,
        url_title: "Review & Approve",
        priority: "1",
        ttl: String(Math.max(1, remainingSeconds(notice, nowMs))),
      });
      return { url, init: { ...base, headers: { "content-type": "application/x-www-form-urlencoded" }, body: body.toString() } };
    }
  }
}
