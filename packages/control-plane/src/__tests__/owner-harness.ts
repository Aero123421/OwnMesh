/**
 * Test-only owner auth harness: a software WebAuthn authenticator (ES256,
 * "none" attestation), a cookie jar, and a node:sqlite D1 adapter with batch
 * transactions. Never imported by Worker code.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { SqlStore, type SqlDatabase, type SqlStatement } from "../store.ts";
import { bytesToBase64Url, base64UrlToBytes, sha256Hex } from "../util.ts";

export const ISSUER = "https://ownmesh.example";
export const OWNER_CODE = "own_0123456789abcdefghijklmnopqrstuv";
export const SESSION_SECRET = "session-secret-with-at-least-thirty-two-bytes";

export async function ownerEnv(extra: Record<string, unknown> = {}) {
  return { OAUTH_ISSUER: ISSUER, SESSION_SECRET, OWNER_TOKEN_HASH: await sha256Hex(OWNER_CODE), ...extra };
}

/**
 * A D1-shaped adapter over node:sqlite. Migrations named before `stopBefore`
 * are applied now; `migrate()` applies the rest (upgrade tests seed in between).
 */
export function sqliteStore(stopBefore?: string): { store: SqlStore; db: DatabaseSync; migrate(): void } {
  const db = new DatabaseSync(":memory:");
  const dir = fileURLToPath(new URL("../../migrations", import.meta.url));
  const names = readdirSync(dir).filter((file) => file.endsWith(".sql")).sort();
  const apply = (selected: string[]) => {
    for (const name of selected) db.exec(readFileSync(join(dir, name), "utf8"));
  };
  apply(stopBefore ? names.filter((name) => name < stopBefore) : names);
  type Value = null | number | string | bigint | Uint8Array;
  const toSqlite = (value: unknown): Value => {
    if (value === undefined) return null;
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    return value as Value;
  };
  let tail: Promise<unknown> = Promise.resolve();
  const adapter: SqlDatabase = {
    prepare(query: string): SqlStatement {
      const statement = db.prepare(query);
      let values: Value[] = [];
      const api: SqlStatement = {
        bind(...input: unknown[]) {
          values = input.map(toSqlite);
          return api;
        },
        async first<T>(column?: string) {
          const row = statement.get(...values) as Record<string, unknown> | undefined;
          return row ? (column ? (row[column] as T) : (row as T)) : null;
        },
        async run() {
          const info = statement.run(...values);
          return { success: true, meta: { changes: Number(info.changes) } };
        },
        async all<T>() {
          return { results: statement.all(...values) as T[] };
        },
      };
      return api;
    },
    async batch<T>(statements: SqlStatement[]): Promise<T[]> {
      const run = async () => {
        db.exec("BEGIN IMMEDIATE");
        try {
          const results: unknown[] = [];
          for (const statement of statements) results.push(await statement.run());
          db.exec("COMMIT");
          return results as T[];
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
      };
      const result = tail.then(run, run);
      tail = result.catch(() => undefined);
      return result;
    },
  };
  return {
    store: new SqlStore(adapter, "sqlite"),
    db,
    migrate: () => apply(stopBefore ? names.filter((name) => name >= stopBefore) : []),
  };
}

/** Browser cookie jar for `__Host-` cookies set by the Worker. */
export class CookieJar {
  readonly #cookies = new Map<string, string>();

  absorb(response: Response): Response {
    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attributes] = line.split(";");
      const index = pair!.indexOf("=");
      const name = pair!.slice(0, index).trim();
      const expired = attributes.some((attribute) => attribute.trim().toLowerCase() === "max-age=0");
      if (expired) this.#cookies.delete(name);
      else this.#cookies.set(name, pair!.slice(index + 1).trim());
    }
    return response;
  }

  get(name: string): string | undefined {
    return this.#cookies.get(name);
  }

  header(): string {
    return [...this.#cookies].map(([name, value]) => `${name}=${value}`).join("; ");
  }

  clone(): CookieJar {
    const copy = new CookieJar();
    for (const [name, value] of this.#cookies) copy.#cookies.set(name, value);
    return copy;
  }
}

function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
    const trimmed = bytes.slice(start);
    return trimmed[0]! & 0x80 ? Uint8Array.from([0, ...trimmed]) : trimmed;
  };
  const r = integer(raw.slice(0, 32));
  const s = integer(raw.slice(32));
  return Uint8Array.from([0x30, r.length + s.length + 4, 0x02, r.length, ...r, 0x02, s.length, ...s]);
}

type CeremonyOptions = { challenge: string };

/** ES256 platform authenticator with "none" attestation and user verification. */
export class SoftAuthenticator {
  counter = 0;
  readonly credentialId = crypto.getRandomValues(new Uint8Array(32));
  readonly keys: CryptoKeyPair;
  readonly origin: string;
  readonly rpId: string;

  private constructor(keys: CryptoKeyPair, origin: string, rpId: string) {
    this.keys = keys;
    this.origin = origin;
    this.rpId = rpId;
  }

  static async create(origin = ISSUER, rpId = new URL(ISSUER).hostname): Promise<SoftAuthenticator> {
    const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    return new SoftAuthenticator(keys as CryptoKeyPair, origin, rpId);
  }

  get id(): string {
    return bytesToBase64Url(this.credentialId);
  }

  #clientData(type: string, challenge: string): Uint8Array {
    return new TextEncoder().encode(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  async #rpIdHash(): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(this.rpId)));
  }

  async register(options: CeremonyOptions) {
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", this.keys.publicKey) as ArrayBuffer);
    const cose = isoCBOR.encode(new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, raw.slice(1, 33)], [-3, raw.slice(33)]]));
    const authData = Uint8Array.from([
      ...(await this.#rpIdHash()),
      0x45,
      0, 0, 0, 0,
      ...new Uint8Array(16),
      this.credentialId.length >> 8, this.credentialId.length & 0xff,
      ...this.credentialId,
      ...cose,
    ]);
    type Cbor = Parameters<typeof isoCBOR.encode>[0];
    const attestation = isoCBOR.encode(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]) as Cbor);
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: {
        clientDataJSON: bytesToBase64Url(this.#clientData("webauthn.create", options.challenge)),
        attestationObject: bytesToBase64Url(attestation),
        transports: ["internal"],
      },
    };
  }

  async assert(options: CeremonyOptions) {
    this.counter += 1;
    const authData = Uint8Array.from([
      ...(await this.#rpIdHash()),
      0x05,
      (this.counter >>> 24) & 0xff, (this.counter >>> 16) & 0xff, (this.counter >>> 8) & 0xff, this.counter & 0xff,
    ]);
    const clientData = this.#clientData("webauthn.get", options.challenge);
    const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.privateKey, Uint8Array.from([...authData, ...clientHash])),
    );
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: bytesToBase64Url(clientData),
        authenticatorData: bytesToBase64Url(authData),
        signature: bytesToBase64Url(derSignature(signature)),
      },
    };
  }
}

export type Fetch = (request: Request) => Promise<Response>;

/** POST same-origin JSON the way the shipped page script does. */
export async function postJson(fetcher: Fetch, jar: CookieJar, path: string, body: unknown): Promise<Response> {
  const response = await fetcher(new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: { origin: ISSUER, "content-type": "application/json", cookie: jar.header() },
    body: JSON.stringify(body),
  }));
  return jar.absorb(response);
}

/** Run `<endpoint>/options` then `/verify` with the authenticator, as the page script does. */
export async function ceremony(
  fetcher: Fetch,
  jar: CookieJar,
  authenticator: SoftAuthenticator,
  endpoint: string,
  mode: "register" | "authenticate",
  body: Record<string, unknown> = {},
): Promise<Response> {
  const options = await postJson(fetcher, jar, `${endpoint}/options`, body);
  if (!options.ok) return options;
  const { options: publicKey } = await options.json() as { options: CeremonyOptions };
  const credential = mode === "register" ? await authenticator.register(publicKey) : await authenticator.assert(publicKey);
  return postJson(fetcher, jar, `${endpoint}/verify`, credential);
}

export function decodeBase64Url(value: string): Uint8Array {
  return base64UrlToBytes(value)!;
}
