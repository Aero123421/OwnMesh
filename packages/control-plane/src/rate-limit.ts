import type { Env } from "./index.ts";
import { MCP_PATHS } from "./mcp-route.ts";
import { bearer, json, sha256Hex } from "./util.ts";

export type RateLimitBinding = {
  limit(options: { key: string }): Promise<{ success: boolean }>;
};

export async function enforceRateLimit(request: Request, env: Env, issuer: string, path: string): Promise<Response | null> {
  const emergency = path === "/v2/admin/lockdown" || path === "/v2/admin/lockdown/lift" ||
    /^\/v1\/devices\/[A-Za-z0-9_-]{1,128}\/contain$/.test(path);
  const mcp = MCP_PATHS.has(path);
  const category = emergency ? "emergency" : mcp ? "mcp" : "auth";
  const strict = emergency ? env.EMERGENCY_RATE_LIMITER : mcp ? env.MCP_RATE_LIMITER : env.AUTH_RATE_LIMITER;
  const coarse = emergency ? undefined : mcp ? env.MCP_IP_RATE_LIMITER : env.AUTH_IP_RATE_LIMITER;
  if (!strict && !coarse) return null;

  try {
    const prefix = `${new URL(issuer).host}:${category}`;
    const address = await sha256Hex(request.headers.get("cf-connecting-ip") || "anonymous");
    const addressKey = `${prefix}:addr:${address}`;
    // The strict address budget applies independently of any presented header.
    const token = mcp ? bearer(request) : null;
    const credential = token ? `${prefix}:cred:${await sha256Hex(token)}` : null;
    const checks = [strict?.limit({ key: addressKey }), coarse?.limit({ key: addressKey })];
    if (credential && strict) checks.push(strict.limit({ key: credential }));
    if ((await Promise.all(checks)).every((result) => result?.success !== false)) return null;
  } catch {
    // A platform rate-limit failure must not prevent credential verification.
    return null;
  }
  return json({ error: "rate_limited", retry_after: 60 }, {
    status: 429, noStore: true, headers: { "retry-after": "60" },
  });
}
