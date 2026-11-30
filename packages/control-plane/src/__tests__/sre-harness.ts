/**
 * Test-only SRE harness: a KV-shaped Durable Object state (get/put with
 * single keys, key arrays, and entry objects; delete; prefix list) and
 * runtime-generated Ed25519 keys. Never imported by Worker code.
 */

export type KvState = DurableObjectState & { data: Map<string, unknown>; puts: number; failPuts: boolean };

export function kvState(data = new Map<string, unknown>()): KvState {
  const state = {
    data,
    puts: 0,
    failPuts: false,
    id: { toString: () => "do_sre_harness", equals: () => false, name: undefined } as DurableObjectId,
    storage: {
      async get(key: string | string[]) {
        if (Array.isArray(key)) {
          const out = new Map<string, unknown>();
          for (const k of key) if (data.has(k)) out.set(k, structuredClone(data.get(k)));
          return out;
        }
        return data.has(key) ? structuredClone(data.get(key)) : undefined;
      },
      async put(key: string | Record<string, unknown>, value?: unknown) {
        if (state.failPuts) throw new Error("storage put failed");
        state.puts += 1;
        if (typeof key === "string") data.set(key, structuredClone(value));
        else for (const [k, v] of Object.entries(key)) data.set(k, structuredClone(v));
      },
      async delete(key: string | string[]) {
        if (Array.isArray(key)) return key.filter((k) => data.delete(k)).length;
        return data.delete(key);
      },
      async list(options: { prefix?: string; limit?: number } = {}) {
        const out = new Map<string, unknown>();
        for (const k of [...data.keys()].sort()) {
          if (options.prefix && !k.startsWith(options.prefix)) continue;
          out.set(k, structuredClone(data.get(k)));
          if (options.limit && out.size >= options.limit) break;
        }
        return out;
      },
    },
    blockConcurrencyWhile: async <T>(fn: () => Promise<T>) => fn(),
    waitUntil: () => undefined,
  };
  return state as unknown as KvState;
}

const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

export type Ed25519TestKey = { publicHex: string; sign(message: string): Promise<string> };

/** Fresh Ed25519 key per call: no key material is ever committed. */
export async function ed25519Key(): Promise<Ed25519TestKey> {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer);
  return {
    publicHex: hex(raw),
    async sign(message: string) {
      return hex(new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, new TextEncoder().encode(message))));
    },
  };
}

/** A DurableObjectNamespace whose stubs forward to in-process objects by name. */
export function namespaceOf(resolve: (name: string) => { fetch(request: Request): Promise<Response> }): DurableObjectNamespace & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    idFromName: (name: string) => ({ name, toString: () => name }) as unknown as DurableObjectId,
    get: (id: DurableObjectId) => ({
      fetch: async (input: Request | string, init?: RequestInit) => {
        const request = typeof input === "string" ? new Request(input, init) : input;
        const name = (id as unknown as { name: string }).name;
        calls.push(`${name} ${new URL(request.url).pathname}`);
        return resolve(name).fetch(request);
      },
    }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace & { calls: string[] };
}
