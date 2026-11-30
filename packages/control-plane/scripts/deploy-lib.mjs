// Pure helpers for scripts/deploy.mjs (#369). No process, network, or file
// side effects here, so `src/deploy-lib.test.ts` can exercise every branch.

export const BOT_FIGHT_GUIDANCE = [
  "Cloudflare Bot Fight Mode (or a WAF/managed challenge) is blocking anonymous MCP clients (Error 1010).",
  "MCP clients such as ChatGPT and Claude cannot solve browser challenges, so the connector will fail.",
  "Fix: Cloudflare dashboard -> Security -> WAF -> Custom rules -> Create rule:",
  '  If: (http.host eq "<host>" and (starts_with(http.request.uri.path, "/mcp") or starts_with(http.request.uri.path, "/oauth") or starts_with(http.request.uri.path, "/.well-known/")))',
  "  Then: Skip -> All remaining custom rules, Super Bot Fight Mode, and Managed Rules.",
  "Free plans cannot skip Bot Fight Mode: turn it off under Security -> Bots for this zone.",
].join("\n");

/** Parse `--domain <host>` / `--domain=<host>`, `--secrets-file <path>`, `--help`. */
export function parseDeployArgs(argv) {
  const out = { domain: undefined, secretsFile: undefined, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") continue; // pnpm may forward the script-argument separator
    const [flag, inline] = arg.startsWith("--") && arg.includes("=") ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)] : [arg, undefined];
    const value = () => {
      const next = inline ?? argv[(i += 1)];
      if (next === undefined || next === "" || (inline === undefined && next.startsWith("--"))) throw new Error(`${flag} requires a value`);
      return next;
    };
    if (flag === "--help" || flag === "-h") out.help = true;
    else if (flag === "--domain") out.domain = validateCustomDomain(value());
    else if (flag === "--secrets-file") out.secretsFile = value();
    else throw new Error(`unknown argument: ${arg}`);
  }
  return out;
}

/**
 * Validate a custom hostname for Day-0 deploys. Accepts `mesh.example.com`
 * or `https://mesh.example.com[/]`; returns the lowercase hostname. Rejects
 * non-HTTPS schemes, paths, ports, credentials, IP literals, wildcards,
 * single-label and local names, and workers.dev (that is the default route).
 */
export function validateCustomDomain(input) {
  const raw = String(input ?? "").trim();
  if (!raw) throw new Error("--domain must be a hostname such as mesh.example.com");
  let host = raw;
  if (raw.includes("://")) {
    let url;
    try {
      url = new URL(raw);
    } catch {
      throw new Error(`--domain is not a valid URL: ${raw}`);
    }
    if (url.protocol !== "https:") throw new Error("--domain must use https (WebAuthn and OAuth require a secure origin)");
    if (url.username || url.password || url.port || (url.pathname && url.pathname !== "/") || url.search || url.hash) {
      throw new Error("--domain must be a bare hostname (no credentials, port, path, query, or fragment)");
    }
    host = url.hostname;
  }
  host = host.toLowerCase().replace(/\.$/, "");
  if (host.includes("*")) throw new Error("--domain cannot be a wildcard; Workers Custom Domains need an exact hostname");
  if (/^\[?[0-9a-f:.]+\]?$/.test(host) && (host.includes(":") || /^[0-9.]+$/.test(host))) throw new Error("--domain must be a DNS hostname, not an IP address");
  const labels = host.split(".");
  if (host.length > 253 || labels.length < 2 || !labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) {
    throw new Error(`--domain is not a valid public hostname: ${raw}`);
  }
  if (/\.(local|localhost|internal|lan|home\.arpa|test|invalid|example)$/.test(`.${host}`) || host === "localhost") {
    throw new Error("--domain must be a public DNS name on a zone in your Cloudflare account");
  }
  if (host.endsWith(".workers.dev")) throw new Error("--domain is for custom domains; workers.dev is used when --domain is omitted");
  return host;
}

/** The issuer for this deploy: the custom domain, else the workers.dev URL Wrangler printed. */
export function issuerFromDeployOutput(output, domain) {
  if (domain) return `https://${domain}`;
  return String(output ?? "").match(/https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.workers\.dev/i)?.[0];
}

/** Parse a Wrangler secrets file (JSON object or .env `KEY=VALUE`) into a string map. */
export function parseSecretsFile(text, name = "secrets file") {
  const body = String(text ?? "").trim();
  if (body.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      throw new Error(`${name} is not valid JSON`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error(`${name} must be a JSON object`);
    for (const [key, value] of Object.entries(parsed)) {
      if (typeof value !== "string") throw new Error(`${name}: ${key} must be a string`);
    }
    return { ...parsed };
  }
  const out = {};
  for (const line of body.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) throw new Error(`${name}: expected KEY=VALUE lines`);
    let value = trimmed.slice(eq + 1).trim();
    if (/^(["']).*\1$/.test(value)) value = value.slice(1, -1);
    out[trimmed.slice(0, eq).trim().replace(/^export\s+/, "")] = value;
  }
  return out;
}

/**
 * Secrets uploaded atomically with the version. With a custom domain,
 * OAUTH_ISSUER ships as a secret: secrets survive later plain `wrangler
 * deploy` runs (plain vars do not), so the WebAuthn RP ID never drifts.
 */
export function deploySecrets(userSecrets, domain) {
  const merged = { ...(userSecrets ?? {}) };
  if (domain) {
    const issuer = `https://${domain}`;
    if (merged.OAUTH_ISSUER !== undefined && merged.OAUTH_ISSUER !== issuer) {
      throw new Error(`OAUTH_ISSUER in the secrets file (${merged.OAUTH_ISSUER}) conflicts with --domain ${domain}`);
    }
    merged.OAUTH_ISSUER = issuer;
  }
  return merged;
}

/**
 * Run `cleanup`, then exit 130 (SIGINT) or 143 (SIGTERM). Node's default for
 * these signals kills the process without firing `exit` hooks, which would
 * leave the temporary secrets file on disk.
 */
export function cleanupOnSignal(cleanup, proc = process) {
  for (const [signal, code] of [["SIGINT", 130], ["SIGTERM", 143]]) {
    proc.once(signal, () => {
      try {
        cleanup();
      } finally {
        proc.exit(code);
      }
    });
  }
}

/** Arguments for `wrangler deploy` (the secrets file path is created by the caller). */
export function wranglerDeployArgs({ domain, secretsPath }) {
  return ["deploy", ...(domain ? ["--domain", domain] : []), ...(secretsPath ? ["--secrets-file", secretsPath] : [])];
}

/**
 * Classify an anonymous `POST /mcp` probe. A healthy deployment answers 401
 * with a Bearer challenge; Cloudflare Bot Fight Mode answers 403 "error code:
 * 1010"; a managed challenge carries `cf-mitigated: challenge`.
 */
export function classifyMcpProbe({ status, headers, body }) {
  const get = (name) => (typeof headers?.get === "function" ? headers.get(name) : headers?.[name]) ?? "";
  const text = String(body ?? "");
  if (status === 401 && /bearer/i.test(get("www-authenticate"))) return { kind: "ok" };
  if (/error code:?\s*1010|error\s*1010/i.test(text) || (status === 403 && /1010/.test(text))) return { kind: "bot_fight_mode" };
  if (/challenge/i.test(get("cf-mitigated")) || (status === 403 && /just a moment|cf-chl/i.test(text))) return { kind: "challenge" };
  return { kind: "unexpected", status };
}

export function botFightGuidance(host) {
  return BOT_FIGHT_GUIDANCE.replace("<host>", host);
}
