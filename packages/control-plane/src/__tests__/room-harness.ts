/**
 * Test-only DeviceRoom harness: node:sqlite D1 adapter (with batch and an
 * optional prepare counter), seeded active device, mock hibernatable sockets,
 * and a mock DurableObjectState. Never imported by Worker code.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { PROTOCOL, type DeviceEnvelope, type SessionAttachment } from "../device-room.ts";
import { DEFAULT_TENANT, SqlStore, type DeviceRecord, type SqlDatabase, type SqlStatement } from "../store.ts";
import { randomId } from "../util.ts";

export const ROOM_SECRET = "room-harness-session-secret-0123456789";
export const ROOM_ISSUER = "https://cp.test";
export const ROOM_PRINCIPAL = "prin_dev";

export function openSqlite(onPrepare?: (query: string) => void): { adapter: SqlDatabase; store: SqlStore; db: DatabaseSync } {
  const db = new DatabaseSync(":memory:");
  const dir = fileURLToPath(new URL("../../migrations", import.meta.url));
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(join(dir, file), "utf8"));
  }
  type SqlVal = null | number | string | bigint | Uint8Array;
  const adapter: SqlDatabase = {
    prepare(query: string): SqlStatement {
      onPrepare?.(query);
      const stmt = db.prepare(query);
      let bound: SqlVal[] = [];
      const api: SqlStatement = {
        bind(...values: unknown[]) {
          bound = values.map((v) => (v === undefined ? null : (v as SqlVal)));
          return api;
        },
        async first<T>(col?: string) {
          const row = stmt.get(...bound) as Record<string, unknown> | undefined;
          if (!row) return null;
          return (col ? row[col] : row) as T;
        },
        async run() {
          const info = stmt.run(...bound) as { changes: number };
          return { success: true, meta: { changes: info.changes }, results: [] };
        },
        async all<T>() {
          return { results: stmt.all(...bound) as T[] };
        },
      };
      return api;
    },
    exec(query: string) {
      db.exec(query);
    },
    async batch<T>(statements: SqlStatement[]): Promise<T[]> {
      db.exec("BEGIN IMMEDIATE");
      try {
        const results: unknown[] = [];
        for (const statement of statements) results.push(await statement.all());
        db.exec("COMMIT");
        return results as T[];
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    },
  };
  return { adapter, store: new SqlStore(adapter, "sqlite"), db };
}

export async function seedDevice(store: SqlStore, deviceId: string, clientScope = "ownmesh.read") {
  await store.ensureBootstrap();
  const device: DeviceRecord = {
    id: deviceId,
    tenant_id: DEFAULT_TENANT,
    principal_id: ROOM_PRINCIPAL,
    name: "room-device",
    hostname: "host",
    os: "test",
    arch: "x64",
    agent_version: "0",
    protocol_version: PROTOCOL,
    public_key: "ab".repeat(32),
    revoked: false,
    created_at: new Date().toISOString(),
    status: "active",
  };
  await store.putDevice(device);
  const credential = await store.issueDeviceCredential(device);
  const client = await store.issueTokens("client_ownmesh_cli", ROOM_PRINCIPAL, clientScope);
  return { device, agentToken: credential.token, clientToken: client.access_token };
}

export type MockSocket = {
  attachment: SessionAttachment | null;
  closed: { code: number; reason: string } | null;
  sent: string[];
  send(data: string): void;
  close(code?: number, reason?: string): void;
  serializeAttachment(att: unknown): void;
  deserializeAttachment(): SessionAttachment | null;
};

export function mockSocket(att: SessionAttachment | null = null): MockSocket {
  const socket: MockSocket = {
    attachment: att,
    closed: null,
    sent: [],
    send(data: string) {
      if (socket.closed) throw new Error("closed");
      socket.sent.push(data);
    },
    close(code = 1000, reason = "") {
      socket.closed = { code, reason };
    },
    serializeAttachment(value: unknown) {
      socket.attachment = value as SessionAttachment;
    },
    deserializeAttachment() {
      return socket.attachment;
    },
  };
  return socket;
}

export type MockState = DurableObjectState & {
  puts: number;
  autoResponse: unknown;
  waited: Promise<unknown>[];
};

export function mockState(sockets: MockSocket[] = [], storage = new Map<string, unknown>()): MockState {
  const state = {
    puts: 0,
    autoResponse: null as unknown,
    waited: [] as Promise<unknown>[],
    id: { toString: () => "do_room_harness", equals: () => false, name: undefined } as DurableObjectId,
    storage: {
      get: async (key: string) => storage.get(key),
      put: async (key: string, value: unknown) => {
        state.puts += 1;
        storage.set(key, structuredClone(value));
      },
      delete: async (key: string) => storage.delete(key),
      list: async () => new Map(storage),
      getAlarm: async () => null,
      setAlarm: async () => undefined,
      deleteAlarm: async () => undefined,
    },
    getWebSockets: () => sockets as unknown as WebSocket[],
    acceptWebSocket: (ws: WebSocket) => {
      sockets.push(ws as unknown as MockSocket);
    },
    setWebSocketAutoResponse: (pair: unknown) => {
      state.autoResponse = pair;
    },
    waitUntil: (promise: Promise<unknown>) => {
      state.waited.push(promise);
    },
    blockConcurrencyWhile: async <T>(fn: () => Promise<T>) => fn(),
  };
  return state as unknown as MockState;
}

export function installWebSocketGlobals(): void {
  const g = globalThis as typeof globalThis & {
    WebSocketPair?: unknown;
    WebSocketRequestResponsePair?: unknown;
  };
  g.WebSocketPair ??= class {
    0 = mockSocket();
    1 = mockSocket();
  };
  g.WebSocketRequestResponsePair ??= class {
    readonly request: string;
    readonly response: string;
    constructor(request: string, response: string) {
      this.request = request;
      this.response = response;
    }
  };
}

const seqs = new Map<string, number>();

export function envelope(
  sessionId: string,
  type: string,
  deviceId: string,
  payload: Record<string, unknown> = {},
  correlation?: string,
): DeviceEnvelope {
  const seq = (seqs.get(sessionId) ?? 0) + 1;
  seqs.set(sessionId, seq);
  const env: DeviceEnvelope = {
    protocol: PROTOCOL,
    message_id: randomId("msg_"),
    type,
    device_id: deviceId,
    seq,
    sent_at: new Date().toISOString(),
    payload,
  };
  if (correlation) env.correlation_id = correlation;
  return env;
}

export function attachment(
  role: "agent" | "client",
  deviceId: string,
  sessionId: string,
  authHash: string,
  extra: Partial<SessionAttachment> = {},
): SessionAttachment {
  return {
    role,
    device_id: deviceId,
    session_id: sessionId,
    connected_at: Date.now(),
    phase: role === "agent" ? "ready" : "connected",
    auth_hash: authHash,
    lastSeq: 0,
    ...(role === "agent" ? { remote_routing_enabled: true } : {}),
    ...extra,
  };
}

export { DEFAULT_TENANT };
