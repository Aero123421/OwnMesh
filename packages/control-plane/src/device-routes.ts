import { encodeDevicePublicKey, type ControlPlaneStore, type DeviceRecord } from "./store.ts";
import { bearer, BodyTooLargeError, json as jsonBase, nowIso, randomId, randomToken,
  readRequestJsonLimited, requireScope, verifyEd25519Hex, type JsonInit } from "./util.ts";

function json(data: unknown, init: JsonInit = {}): Response {
  return jsonBase(data, { ...init, noStore: true });
}

async function readDeviceJson(request: Request): Promise<Record<string, unknown> | Response> {
  try {
    return await readRequestJsonLimited<Record<string, unknown>>(request, 16 * 1024);
  } catch (error) {
    return error instanceof BodyTooLargeError
      ? json({ error: "request_too_large" }, { status: 413 })
      : json({ error: "invalid_request", field: "body" }, { status: 400 });
  }
}

function validMetadata(value: unknown, maxBytes: number): value is string {
  return typeof value === "string" && !UNICODE_CONTROL.test(value) && new TextEncoder().encode(value).byteLength <= maxBytes;
}

function validDeviceIdentifier(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
}

function textOr(value: unknown, fallback: string): string {
  return typeof value === "string" && value.length ? value : fallback;
}

type Presence = "online" | "offline" | "unknown";
type PresenceProbe = (device: DeviceRecord) => Promise<Presence>;
const PRESENCE_CONCURRENCY = 6;

async function devicesWithPresence(devices: DeviceRecord[], probe: PresenceProbe) {
  const pending = devices.entries();
  const results: Array<DeviceRecord & { connection_status: Presence }> = [];
  const workers = Array.from({ length: Math.min(PRESENCE_CONCURRENCY, devices.length) }, async () => {
    for (const [index, device] of pending) {
      results[index] = { ...device, connection_status: await probe(device).catch(() => "unknown") };
    }
  });
  await Promise.all(workers);
  return results;
}

// ---------------------------------------------------------------------------
// Device registry + enrollment (server contract for cli-auth-09)
// ---------------------------------------------------------------------------

const DEVICE_METADATA_BODY_MAX_BYTES = 4 * 1024;
const DEVICE_NAME_MAX_BYTES = 128;
const DEVICE_LABEL_MAX_BYTES = 64;
const DEVICE_LABELS_MAX = 16;
const UNICODE_CONTROL = /\p{Cc}/u;

function normalizeDeviceName(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const normalized = value.trim();
  if (
    normalized.length === 0 ||
    UNICODE_CONTROL.test(value) ||
    new TextEncoder().encode(normalized).byteLength > DEVICE_NAME_MAX_BYTES
  ) {
    return null;
  }
  return normalized;
}

/** Stable first-occurrence dedupe; labels remain non-authoritative metadata. */
function normalizeDeviceLabels(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length > DEVICE_LABELS_MAX) return null;
  const labels: string[] = [];
  const seen = new Set<string>();
  for (const raw of value) {
    if (typeof raw !== "string") return null;
    const label = raw.trim();
    if (
      label.length === 0 ||
      UNICODE_CONTROL.test(label) ||
      new TextEncoder().encode(label).byteLength > DEVICE_LABEL_MAX_BYTES
    ) {
      return null;
    }
    if (!seen.has(label)) {
      seen.add(label);
      labels.push(label);
    }
  }
  return labels;
}

/** Device registry and Ed25519 enrollment proof endpoints. */
export async function handleDevices(
  req: Request,
  store: ControlPlaneStore,
  url: URL,
  options?: { presenceForDevice?: PresenceProbe },
): Promise<Response> {
  const token = bearer(req);
  if (!token) return json({ error: "unauthorized" }, { status: 401 });
  const rec = await store.getAccess(token);
  if (!rec) return json({ error: "invalid_token" }, { status: 401 });
  if (!requireScope(rec.scope, "ownmesh.device")) {
    return json({ error: "insufficient_scope" }, { status: 403 });
  }

  const metadataPath = /^\/v1\/devices\/([A-Za-z0-9_-]{1,128})$/.exec(url.pathname);
  if (metadataPath && req.method === "PATCH") {
    let body: unknown;
    try {
      body = await readRequestJsonLimited<unknown>(req, DEVICE_METADATA_BODY_MAX_BYTES);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        return json({ error: "request_too_large" }, { status: 413 });
      }
      return json({ error: "invalid_request", field: "body" }, { status: 400 });
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return json({ error: "invalid_request", field: "body" }, { status: 400 });
    }
    const object = body as Record<string, unknown>;
    const keys = Object.keys(object);
    if (
      keys.length === 0 ||
      keys.some((key) => key !== "name" && key !== "labels")
    ) {
      return json({ error: "invalid_request", field: "body" }, { status: 400 });
    }

    const patch: { name?: string; labels?: string[] } = {};
    if (Object.prototype.hasOwnProperty.call(object, "name")) {
      const name = normalizeDeviceName(object.name);
      if (name === null) {
        return json({ error: "invalid_request", field: "name" }, { status: 400 });
      }
      patch.name = name;
    }
    if (Object.prototype.hasOwnProperty.call(object, "labels")) {
      const labels = normalizeDeviceLabels(object.labels);
      if (labels === null) {
        return json({ error: "invalid_request", field: "labels" }, { status: 400 });
      }
      patch.labels = labels;
    }

    const deviceId = metadataPath[1]!;
    const device = await store.updateDeviceMetadata(deviceId, rec.principal, patch);
    if (!device) return json({ error: "not_found" }, { status: 404 });
    await store.appendAudit({
      id: randomId("aud_"),
      tenant_id: rec.tenant_id,
      principal_id: rec.principal,
      device_id: deviceId,
      kind: "device.metadata_updated",
      summary: "device display metadata updated",
      created_at: nowIso(),
      meta: {
        fields: Object.keys(patch).sort(),
        ...(patch.labels ? { label_count: patch.labels.length } : {}),
      },
    });
    return json({ ok: true, device });
  }

  if (url.pathname === "/v1/devices/enroll" && req.method === "POST") {
    const body = await readDeviceJson(req);
    if (body instanceof Response) return body;
    if (typeof body.public_key !== "string" || !/^[0-9a-fA-F]{64}$/.test(body.public_key)) {
      return json({ error: "invalid_request", field: "public_key" }, { status: 400 });
    }
    for (const [field, maxBytes] of Object.entries({
      hostname: 255, os: 64, arch: 64, agent_version: 64, protocol_version: 64,
    })) {
      const value = body[field];
      if (value !== undefined && !validMetadata(value, maxBytes)) {
        return json({ error: "invalid_request", field }, { status: 400 });
      }
    }
    const deviceId = randomId("dev_");
    const created = nowIso();
    const name = normalizeDeviceName(body.name ?? body.hostname ?? deviceId);
    if (name === null) {
      return json({ error: "invalid_request", field: "name" }, { status: 400 });
    }
    const labels = body.labels === undefined ? [] : normalizeDeviceLabels(body.labels);
    if (labels === null) {
      return json({ error: "invalid_request", field: "labels" }, { status: 400 });
    }
    const device: DeviceRecord = {
      id: deviceId,
      tenant_id: rec.tenant_id,
      principal_id: rec.principal,
      name,
      labels,
      hostname: textOr(body.hostname, body.name === undefined ? "unknown" : name),
      os: textOr(body.os, "unknown"),
      arch: textOr(body.arch, "unknown"),
      agent_version: textOr(body.agent_version, "0"),
      protocol_version: textOr(body.protocol_version, "ownmesh.device/1.0"),
      public_key: body.public_key,
      revoked: false,
      created_at: created,
      status: "pending",
    };
    // Persist with metadata envelope for SQL store compatibility.
    const toStore: DeviceRecord = {
      ...device,
      public_key: encodeDevicePublicKey(body.public_key, device),
    };
    await store.putDevice(toStore);
    await store.bindDeviceTokenFamily(deviceId, rec.refresh_family); // #374: this CLI credential lives on the device
    // Every daemon creates a device-local `ws_default`. Register its id under
    // this exact device at enrollment time so pre-ready and legacy Agents do
    // not inherit another device's same-named custody row. The root never
    // leaves the Agent, and the reservation stays pending until a generation
    // is observed.
    await store.putWorkspace({
      workspace_id: "ws_default",
      tenant_id: rec.tenant_id,
      device_id: deviceId,
      owner_principal_id: rec.principal,
      version: 1,
      active: false,
      created_at: created,
      updated_at: created,
    });
    const nonce = randomToken("n_").slice(0, 24);
    const challengeId = randomId("ech_");
    const message = `ownmesh-device-challenge:${nonce}:${deviceId}`;
    const expiresAt = nowIso(Date.now() + 5 * 60 * 1000);
    await store.putEnrollmentChallenge({
      id: challengeId,
      device_id: deviceId,
      nonce,
      message,
      expires_at: expiresAt,
      consumed: false,
    });
    await store.appendAudit({
      id: randomId("aud_"),
      tenant_id: rec.tenant_id,
      principal_id: rec.principal,
      device_id: deviceId,
      kind: "device.enroll_started",
      summary: `enroll ${device.name}`,
      created_at: created,
    });
    const enr = await store.issueTokens(
      rec.client_id,
      rec.principal,
      "ownmesh.device",
      undefined,
      5 * 60 * 1000,
    );
    return json(
      {
        device_id: deviceId,
        enrollment_token: enr.access_token,
        expires_in: 300,
        challenge: {
          id: challengeId,
          nonce,
          message,
          expires_at: expiresAt,
        },
        connect_path: "/agent/connect",
        device,
      },
      { status: 201 },
    );
  }

  if (url.pathname === "/v1/devices/enroll/proof" && req.method === "POST") {
    const body = await readDeviceJson(req);
    if (body instanceof Response) return body;
    if (!validDeviceIdentifier(body.device_id) || !validDeviceIdentifier(body.challenge_id) ||
        typeof body.signature !== "string" || !/^[a-fA-F0-9]{128}$/.test(body.signature)) {
      return json({ error: "invalid_request" }, { status: 400 });
    }
    const device = await store.getDevice(body.device_id);
    if (!device || device.principal_id !== rec.principal || device.tenant_id !== rec.tenant_id) {
      return json({ error: "not_found" }, { status: 404 });
    }
    if (device.revoked) return json({ error: "device_revoked" }, { status: 403 });
    const ch = await store.getEnrollmentChallenge(body.challenge_id);
    if (!ch || ch.device_id !== body.device_id) {
      return json({ error: "invalid_challenge" }, { status: 400 });
    }
    if (device.status !== "pending") return json({ error: "invalid_device_state" }, { status: 409 });
    if (!(await verifyEd25519Hex(device.public_key, ch.message, body.signature))) {
      return json({ error: "invalid_proof" }, { status: 400 });
    }
    const credential = await store.activateDeviceAndIssueCredential(body.device_id, body.challenge_id);
    if (!credential) return json({ error: "challenge_consumed_or_expired" }, { status: 400 });
    const activeDevice = await store.getDevice(body.device_id);
    if (!activeDevice) return json({ error: "not_found" }, { status: 404 });
    await store.appendAudit({
      id: randomId("aud_"),
      tenant_id: rec.tenant_id,
      principal_id: rec.principal,
      device_id: body.device_id,
      kind: "device.enroll_proof",
      summary: "enrollment proof accepted",
      created_at: nowIso(),
      meta: { challenge_id: body.challenge_id },
    });
    return json({
      ok: true,
      status: "active",
      device: activeDevice,
      device_credential: credential.token,
      credential_expires_at: nowIso(credential.expires_at),
      connect_path: "/agent/connect",
    });
  }

  if (
    (url.pathname === "/v1/devices/revoke" && req.method === "POST") ||
    (url.pathname === "/v1/devices" && req.method === "DELETE")
  ) {
    let id = url.searchParams.get("id") || "";
    if (req.method === "POST") {
      const body = await readDeviceJson(req);
      if (body instanceof Response) return body;
      if (body.id !== undefined && !validDeviceIdentifier(body.id)) return json({ error: "invalid_request", field: "id" }, { status: 400 });
      id = textOr(body.id, id);
    }
    if (!validDeviceIdentifier(id)) return json({ error: "invalid_request" }, { status: 400 });
    const ok = await store.revokeDevice(id, rec.principal);
    await store.appendAudit({
      id: randomId("aud_"),
      tenant_id: rec.tenant_id,
      principal_id: rec.principal,
      device_id: id,
      kind: "device.revoke",
      summary: ok ? "device revoked" : "device revoke failed",
      created_at: nowIso(),
    });
    return json({ ok });
  }

  if (url.pathname === "/v1/devices" && req.method === "GET") {
    const devices = await store.listDevices(rec.principal);
    const presence = options?.presenceForDevice;
    const withPresence = presence ? await devicesWithPresence(devices, presence) : devices;
    return json({ devices: withPresence });
  }

  // The legacy direct-create endpoint bypassed key proof and is intentionally
  // retired. Callers must use /enroll followed by /enroll/proof.
  if (url.pathname === "/v1/devices" && req.method === "POST") {
    return json({ error: "proof_required", enroll: "/v1/devices/enroll" }, { status: 410 });
  }

  return json({ error: "not_found", path: url.pathname }, { status: 404 });
}

