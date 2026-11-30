/**
 * Defense-in-depth SSRF guard for outbound approval webhooks (#389).
 *
 * Built-in adapters are pinned to their vendor host over HTTPS:443. Custom
 * targets (`generic`, self-hosted `ntfy`) must be HTTPS:443 with a DNS name
 * (never an IP literal, userinfo, or local-only suffix) whose every A/AAAA
 * answer from Cloudflare DNS-over-HTTPS is a public unicast address with a TTL
 * of at least 60s; every CNAME in the chain must meet the same TTL floor, and a
 * truncated (TC) answer is never trusted. DNS failures fail closed. Every webhook `fetch` uses
 * `redirect: "manual"` and treats any 3xx as a final failure, so a redirect
 * can never bounce the request somewhere else. (workerd rejects
 * `redirect: "error"` outright: "use manual and check the status".)
 */

export type WebhookAdapter = "generic" | "ntfy" | "slack" | "discord" | "pushover";

export const WEBHOOK_ADAPTERS: readonly WebhookAdapter[] = ["generic", "ntfy", "slack", "discord", "pushover"];

/** Exact hosts plus a path prefix (or an exact path) for vendor adapters. */
const PINNED: Partial<Record<WebhookAdapter, { hosts: readonly string[]; path: string; exact?: true }>> = {
  slack: { hosts: ["hooks.slack.com"], path: "/services/" },
  discord: { hosts: ["discord.com", "discordapp.com"], path: "/api/webhooks/" },
  pushover: { hosts: ["api.pushover.net"], path: "/1/messages.json", exact: true },
};

export const MIN_DNS_TTL_SECONDS = 60;
export const MAX_WEBHOOK_URL_LENGTH = 2048;

/** Redirect mode for every webhook/DoH request; 3xx responses are never followed. */
export const WEBHOOK_FETCH_REDIRECT = "manual" as const;

export type SsrfVerdict = { ok: true; url: URL } | { ok: false; reason: string };

export type DnsAnswer = { address: string; ttl: number };

/** A resolver saw a CNAME in the chain whose TTL is below MIN_DNS_TTL_SECONDS. */
export class DnsTtlTooLowError extends Error {}
export type DnsResolver = (host: string, type: "A" | "AAAA") => Promise<DnsAnswer[]>;

const LOCAL_SUFFIXES = [".local", ".internal", ".localhost", ".lan", ".home.arpa", ".intranet", ".corp"];

export function isWebhookAdapter(value: unknown): value is WebhookAdapter {
  return typeof value === "string" && (WEBHOOK_ADAPTERS as readonly string[]).includes(value);
}

function parseIpv4(host: string): number[] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  return octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255) ? octets : null;
}

/** Parse an IPv6 literal (no brackets, no zone) into 8 hextets. */
export function parseIpv6(raw: string): number[] | null {
  let host = raw.toLowerCase();
  if (host.includes("%") || !/^[0-9a-f:.]+$/.test(host)) return null;
  let tail: number[] = [];
  const lastColon = host.lastIndexOf(":");
  if (host.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4(host.slice(lastColon + 1));
    if (!v4) return null;
    tail = [(v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!];
    host = `${host.slice(0, lastColon + 1)}0`;
  }
  const halves = host.split("::");
  if (halves.length > 2) return null;
  const toWords = (s: string): number[] | null => {
    if (s === "") return [];
    const words = s.split(":").map((w) => (/^[0-9a-f]{1,4}$/.test(w) ? parseInt(w, 16) : NaN));
    return words.every(Number.isFinite) ? words : null;
  };
  const head = toWords(halves[0]!);
  const rest = halves.length === 2 ? toWords(halves[1]!) : [];
  if (!head || !rest) return null;
  const wordsNeeded = 8 - (tail.length ? 1 : 0);
  let words: number[];
  if (halves.length === 2) {
    const fill = wordsNeeded - head.length - rest.length;
    if (fill < 1) return null;
    words = [...head, ...new Array<number>(fill).fill(0), ...rest];
  } else {
    // Without "::" every hextet is explicit; an over-long IPv4-embedded literal
    // (e.g. 1:2:3:4:5:6:7:1.2.3.4) must not be silently truncated.
    if (head.length !== wordsNeeded) return null;
    words = head;
  }
  if (tail.length) words = [...words.slice(0, wordsNeeded - 1), ...tail];
  return words.length === 8 ? words : null;
}

function v4Forbidden([a, b, c]: number[]): boolean {
  return (
    a === 0 || a === 10 || a === 127 || a! >= 224 ||
    (a === 100 && b! >= 64 && b! <= 127) || // CGNAT 100.64.0.0/10
    (a === 169 && b === 254) || // link-local incl. 169.254.169.254 metadata
    (a === 172 && b! >= 16 && b! <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

function v6Forbidden(w: number[]): boolean {
  const zeroPrefix = (n: number) => w.slice(0, n).every((x) => x === 0);
  if (zeroPrefix(5) && (w[5] === 0 || w[5] === 0xffff)) return true; // ::, ::1, ::/96, ::ffff:0:0/96
  if (zeroPrefix(4) && w[4] === 0xffff && w[5] === 0) return true; // IPv4-translated ::ffff:0:0:0/96
  const first = w[0]!;
  return (
    (first & 0xfe00) === 0xfc00 || // ULA fc00::/7
    (first & 0xffc0) === 0xfe80 || // link-local fe80::/10
    (first & 0xffc0) === 0xfec0 || // deprecated site-local fec0::/10
    (first & 0xff00) === 0xff00 || // multicast
    first === 0x2002 || // 6to4 embeds IPv4
    (first === 0x0064 && w[1] === 0xff9b) || // NAT64 64:ff9b::/96
    (first === 0x0100 && w.slice(1, 4).every((x) => x === 0)) || // discard 100::/64
    (first === 0x2001 && w[1] === 0x0db8) || // documentation
    (first === 0x2001 && w[1]! < 0x0200) // 2001::/23 IETF special purpose (Teredo etc.)
  );
}

/** True for any address a webhook must never reach. Unparseable → forbidden. */
export function isForbiddenIp(address: string): boolean {
  const v4 = parseIpv4(address);
  if (v4) return v4Forbidden(v4);
  const v6 = parseIpv6(address.replace(/^\[|\]$/g, ""));
  return v6 ? v6Forbidden(v6) : true;
}

function isIpLiteral(hostname: string): boolean {
  return parseIpv4(hostname) !== null || hostname.startsWith("[") || hostname.includes(":");
}

/** Synchronous URL checks; vendor adapters are fully decided here. */
export function checkWebhookUrl(adapter: WebhookAdapter, raw: unknown): SsrfVerdict {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_WEBHOOK_URL_LENGTH) {
    return { ok: false, reason: "invalid_url" };
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: "invalid_url" };
  }
  if (url.protocol !== "https:") return { ok: false, reason: "https_required" };
  if (url.port !== "" && url.port !== "443") return { ok: false, reason: "port_443_required" };
  if (url.username || url.password) return { ok: false, reason: "userinfo_forbidden" };
  if (url.hash) return { ok: false, reason: "fragment_forbidden" };
  // WHATWG parsing already canonicalized decimal/hex IPv4 forms to dotted quads.
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (isIpLiteral(host)) return { ok: false, reason: "ip_literal_forbidden" };
  if (!host.includes(".") || host === "localhost" || LOCAL_SUFFIXES.some((s) => host.endsWith(s))) {
    return { ok: false, reason: "local_host_forbidden" };
  }
  const pinned = PINNED[adapter];
  if (pinned) {
    if (!pinned.hosts.includes(host)) return { ok: false, reason: "adapter_host_mismatch" };
    const pathOk = pinned.exact ? url.pathname === pinned.path : url.pathname.startsWith(pinned.path);
    if (!pathOk) return { ok: false, reason: "adapter_path_mismatch" };
  }
  return { ok: true, url };
}

/** Full guard: static checks, then DoH resolution for custom-host adapters. */
export async function guardWebhookUrl(
  adapter: WebhookAdapter,
  raw: unknown,
  resolve: DnsResolver,
): Promise<SsrfVerdict> {
  const verdict = checkWebhookUrl(adapter, raw);
  if (!verdict.ok || PINNED[adapter]) return verdict;
  const host = verdict.url.hostname.toLowerCase().replace(/\.$/, "");
  let answers: DnsAnswer[];
  try {
    const [a, aaaa] = await Promise.all([resolve(host, "A"), resolve(host, "AAAA")]);
    answers = [...a, ...aaaa];
  } catch (error) {
    return { ok: false, reason: error instanceof DnsTtlTooLowError ? "dns_ttl_too_low" : "dns_unavailable" };
  }
  if (answers.length === 0) return { ok: false, reason: "dns_no_address" };
  if (answers.some((answer) => isForbiddenIp(answer.address))) return { ok: false, reason: "private_address_forbidden" };
  if (answers.some((answer) => !(answer.ttl >= MIN_DNS_TTL_SECONDS))) return { ok: false, reason: "dns_ttl_too_low" };
  return verdict;
}

type Fetcher = (input: string, init: RequestInit) => Promise<Response>;

/** Cloudflare DoH JSON resolver (https://cloudflare-dns.com/dns-query). */
export function cloudflareDohResolver(fetcher: Fetcher = (input, init) => fetch(input, init)): DnsResolver {
  return async (host, type) => {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`;
    const response = await fetcher(url, {
      headers: { accept: "application/dns-json" },
      redirect: WEBHOOK_FETCH_REDIRECT,
      signal: AbortSignal.timeout(3_000),
    });
    if (!response.ok) throw new Error("doh_failed");
    const body = (await response.json()) as { Status?: unknown; TC?: unknown; Answer?: unknown };
    // A truncated answer may omit records; never trust a partial address set.
    if (body.TC === true) throw new Error("doh_truncated");
    // NOERROR (0) and NXDOMAIN (3) are definitive; anything else fails closed.
    if (body.Status === 3) return [];
    if (body.Status !== 0) throw new Error("doh_status");
    const wanted = type === "A" ? 1 : 28;
    const records = (Array.isArray(body.Answer) ? body.Answer : [])
      .filter((a): a is { type: unknown; data: unknown; TTL: unknown } => !!a && typeof a === "object");
    // Every CNAME (type 5) in the chain must be as stable as the addresses,
    // even when this query type returned no address at all.
    if (records.some((a) => a.type === 5 && !(Number(a.TTL) >= MIN_DNS_TTL_SECONDS))) {
      throw new DnsTtlTooLowError("doh_cname_ttl");
    }
    return records
      .filter((a) => a.type === wanted)
      .map((a) => ({ address: String(a.data), ttl: Number(a.TTL) }));
  };
}
