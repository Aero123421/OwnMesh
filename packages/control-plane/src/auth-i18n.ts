import { ja } from "./auth-i18n-ja.ts";
import { ru } from "./auth-i18n-ru.ts";
import { zh } from "./auth-i18n-zh.ts";

/** UI locales; each value is also the page's `<html lang>`. */
export type AuthLocale = "en-US" | "ja-JP" | "zh-Hans" | "ru-RU";

export const AUTH_LOCALES: readonly AuthLocale[] = ["en-US", "ja-JP", "zh-Hans", "ru-RU"];

/**
 * English is the source catalog. Every other locale is declared `: AuthMessages`
 * (ADR 0005), so a missing or extra key is a type error and fails the pipeline.
 */
export const en = {
  common: {
    requestFailed: "Request could not be completed",
    requestRecovery: "Open approvals or passkey settings to continue.",
    approvalLink: "Approvals",
    passkeysLink: "Passkey settings",
    skipToContent: "Skip to main content",
    footerDefault: "No central telemetry",
    closeTab: "You can close this tab",
    notRecorded: "Not recorded",
  },
  login: {
    title: "OwnMesh sign in",
    eyebrowSignIn: "Owner authentication",
    eyebrowSetup: "Initial owner setup",
    headingSignIn: "Unlock your private mesh",
    headingSetup: "Create the owner identity",
    introSignIn: "Use the passkey registered for this self-hosted instance.",
    introSetup: "Enter the one-time owner code, then create the first passkey.",
    ownerCode: "One-time owner code",
    signIn: "Sign in with passkey",
    create: "Create owner passkey",
    note: "Private keys stay inside your authenticator. OwnMesh stores only the public credential.",
    helpSummary: "Can't use this passkey?",
    help: "For a headless server, run ownmesh login --device and open its URL on a phone or computer that has this passkey. If every passkey is lost, run pnpm run owner:init -- --reset-passkey from the control-plane deployment.",
    freshEyebrow: "Fresh passkey required",
    freshHeading: "Confirm it's you",
    freshSingle: (operationId: string) =>
      `Approving operation ${operationId} needs a fresh passkey check, even though you are already signed in.`,
    freshBatch: (count: number) =>
      `Approving ${count} selected operations needs one fresh passkey check, even though you are already signed in.`,
    domainChanged: (rpId: string) =>
      `No passkey is registered for ${rpId}. After a domain move, register one here with a recovery code. After upgrading from an older version, run pnpm run owner:init -- --reset-passkey from the control-plane deployment.`,
    recoverLink: "Use a recovery code",
  },
  consent: {
    title: (name: string) => `Authorize ${name} — OwnMesh`,
    eyebrow: "OAuth authorization",
    heading: "Review this connection request",
    intro: "Check where you will be sent back, then decide. Approve only apps you started yourself.",
    returnsTo: "Returns to",
    verified: "Verified",
    verifiedChatGpt: "OwnMesh matched this return address to ChatGPT's published client.",
    verifiedCimd: "The client's published metadata lists this return address.",
    unverified: "This client registered itself. OwnMesh has not verified who runs this address.",
    clientName: "Client name (self-reported)",
    clientId: "Client ID",
    registration: "Registration",
    protocol: "Protocol",
    provenance: { chatgpt: "ChatGPT stateless", cimd: "CIMD", registered: "registered" },
    loopback:
      "Loopback redirect: verify the host and port belong to the app you started locally. A different local process could be listening on a nearby port.",
    scopesHeading: "Requested access",
    policyNote:
      "Your device policy remains the final authority. The requesting app cannot bypass local workspace, command, or approval rules.",
    authorize: "Authorize connection",
    deny: "Deny",
    footer: "One-time consent / 5 minute expiry",
  },
  scopes: {
    "ownmesh.read": "Read device status and permitted workspace content.",
    "ownmesh.write": "Create or modify content inside permitted workspaces.",
    "ownmesh.exec": "Run commands allowed by the local device policy.",
    "ownmesh.session": "Open and control permitted interactive sessions.",
    "ownmesh.device": "Discover and address devices enrolled in this instance.",
    "ownmesh.admin": "Opt-in device administration through MCP v2 (policy, grants, daemon unlock). Requires a separate grant.",
    offline_access: "Keep this client connected using rotating refresh tokens.",
    unknown: "Access requested by this OAuth client.",
  },
  device: {
    entryTitle: "Device sign in — OwnMesh",
    eyebrow: "Device authorization",
    entryHeading: "Enter the code from your terminal",
    entryIntro: "Use this page when OwnMesh is running on a server without a local browser.",
    codeLabel: "One-time device code",
    codeInvalid: "That code is invalid, expired, or already used. Check your terminal and try again.",
    continue: "Continue",
    entryFooter: "RFC 8628 device flow",
    reviewTitle: "Authorize device — OwnMesh",
    reviewHeading: "Authorize this device",
    reviewIntro: "Confirm the terminal or headless server that requested this one-time code.",
    client: "Client (self-reported)",
    userCode: "User code",
    expires: "Code expires",
    formExpires: "This page expires",
    authorize: "Authorize device",
    deny: "Deny",
    reviewFooter: "One-time device authorization",
    approvedTitle: "Device authorized — OwnMesh",
    deniedTitle: "Device denied — OwnMesh",
    approvedHeading: "Device authorized",
    deniedHeading: "Device denied",
    approvedIntro: "Return to the terminal. It can now complete the token exchange.",
    deniedIntro: "Return to the terminal. The request was denied and no token will be issued.",
    consumed: "This one-time decision has been consumed and cannot be replayed.",
    unusableTitle: "Device confirmation not completed — OwnMesh",
    formExpiredHeading: "This confirmation page expired",
    formExpiredIntro: "Nothing was authorized. The code in your terminal may still be valid: enter it again to open a new confirmation page.",
    codeExpiredHeading: "This device code expired",
    codeExpiredIntro: "Nothing was authorized. Run the sign-in command in your terminal again to get a new code.",
    decidedHeading: "This request was already decided",
    decidedIntro: "This code was already authorized or denied. Return to the terminal to see the result.",
    unusableHeading: "This confirmation could not be used",
    unusableIntro: "Nothing was authorized. Enter the code from your terminal again.",
    enterCodeLink: "Enter a device code",
  },
  connect: {
    title: "Manual ChatGPT fallback — OwnMesh",
    eyebrow: "Compatibility fallback",
    heading: "Register an older ChatGPT client",
    intro:
      "Current ChatGPT clients need only the MCP URL. Use this page only when automatic OAuth registration is unavailable.",
    endpoint: "MCP endpoint",
    clientType: "Client type",
    clientTypeValue: "Public + PKCE S256",
    callback: "Exact ChatGPT callback URL",
    submit: "Create fallback client",
    footer: "Manual fallback only",
    readyTitle: "ChatGPT client ready — OwnMesh",
    readyHeading: "OAuth client ready",
    readyIntro: "Paste the public client ID into ChatGPT, then complete OwnMesh authorization.",
    clientId: "Client ID",
    authentication: "Authentication",
    noSecret: "No client secret is used or generated.",
    copy: "Copy",
    copyEndpoint: "Copy MCP endpoint",
    copyClientId: "Copy client ID",
  },
  approve: {
    detailsLink: "View details",
    confirmDenyAll: (count: number) =>
      count === 1 ? "Deny the 1 pending operation listed above?" : `Deny the ${count} pending operations listed above?`,
    confirmDenial: "Confirm denial",
    eyebrow: "Local policy escalation",
    listTitle: "Pending approvals — OwnMesh",
    listHeading: "Review pending operations",
    listIntro:
      "Select a set to approve with one passkey assertion, or deny all pending operations. Denial does not execute anything.",
    listLegend: "Operations waiting for approval",
    listEmpty: "No operations are waiting for approval.",
    reviewSelected: "Review selected",
    denyAll: "Deny all pending",
    listNote:
      "Approve still requires a fresh passkey bound to the exact selected set. Notification channels never carry approval authority.",
    listLimited: (limit: number) =>
      `Only the newest ${limit} undecided operations are shown. Older ones stay pending and appear here once these are handled.`,
    missingHash: "Missing payload hash. This operation cannot be approved here.",
    batchTitle: "Approve selected operations — OwnMesh",
    batchHeading: "Review the exact selected set",
    batchIntro:
      "This passkey assertion is bound to the selected operations and their payload hashes. Each decision is consumed once.",
    batchNote: "The set cannot be edited here; changing membership requires a new assertion.",
    approveAll: "Approve all selected",
    denyAllSelected: "Deny all selected",
    singleTitle: "Approve operation — OwnMesh",
    singleHeading: "Review the exact operation",
    singleIntro: "This action needs an explicit decision from the authenticated OwnMesh owner.",
    singleNote:
      "OwnMesh binds this decision to the exact action hash and expiry before device execution. Local device policy remains the final authority.",
    approve: "Approve operation",
    deny: "Deny",
    zone1Title: "Verified by OwnMesh",
    zone1Hint: "Recorded by the OwnMesh control plane. The AI client cannot change these facts.",
    zone2Title: "From the AI client — not verified",
    zone2Hint: "Written by the AI client. It may be wrong or misleading. Compare it with the verified facts.",
    risk: "Risk",
    riskLevel: { critical: "Critical", high: "High", medium: "Medium", low: "Low" },
    operation: "Operation",
    tool: "Tool",
    device: "Device",
    client: "Client",
    workspace: "Workspace",
    expires: "Expires",
    expiresIn: (iso: string, minutes: number) => `${iso} (in ${minutes} min)`,
    expired: (iso: string) => `${iso} (expired)`,
    payloadHash: "Payload SHA-256",
    summary: "Summary",
    reason: "Reason",
    localTarget: "Local target",
    noDescription: "The AI client supplied no description.",
    rawAction: "Raw action JSON (exact canonical record)",
    resultTitle: "Decision delivered — OwnMesh",
    approvedHeading: "Approval sent to device",
    deniedHeading: "Denial sent to device",
    resultIntro: "The exact-bound decision was delivered. The device result is authoritative.",
    resultNote:
      "OwnMesh is waiting for the device result. Local device policy remains the final authority.",
    status: "Status",
    denyAllTitle: "Pending operations denied — OwnMesh",
    denyAllHeading: "Denial recorded",
    denyAllIntro: "Deny-all does not execute device actions. Each listed operation was denied independently.",
    denyAllNone: "No pending operations.",
    denyAllPartialTitle: "Deny-all incomplete — OwnMesh",
    denyAllPartialHeading: "Some denials were not recorded",
    denyAllPartialIntro: "Deny-all does not execute device actions. Each row shows its own result; an operation on a failed row may still be pending.",
    denyAllCount: (denied: number, total: number) => `Denied ${denied} of ${total} operations in this request.`,
    denyAllRemaining: (count: number) =>
      count === 1 ? "1 undecided operation is still pending." : `${count} undecided operations are still pending.`,
    denyAllRemainingMany: (limit: number) => `${limit} or more undecided operations are still pending.`,
    denyAllNoneRemaining: "No undecided operations remain.",
    backToInbox: "Back to pending approvals",
    batchOkTitle: "Decisions delivered — OwnMesh",
    batchPartialTitle: "Approval delivery incomplete — OwnMesh",
    batchApprovedHeading: "Approvals sent to devices",
    batchDeniedHeading: "Denials sent to devices",
    batchPartialHeading: "Some decisions were not delivered",
    batchResultIntro: "Each selected operation is consumed independently. Device results remain authoritative.",
    rowDenied: "denied",
    rowDelivered: "delivered",
    rowFailed: "failed",
    previewNote: "Approving or denying needs a fresh passkey check. Your browser asks for it when you choose.",
  },
  settings: {
    title: "Passkeys — OwnMesh",
    eyebrow: "Owner settings",
    heading: "Passkeys and sessions",
    intro: "Manage the passkeys that can sign in to this OwnMesh instance.",
    stepUpNote: "Confirm with a passkey before you add, rename, or remove passkeys or create recovery codes.",
    stepUp: "Confirm with passkey",
    stepUpActive: "Confirmed. You can make changes for 5 minutes.",
    passkeysHeading: "Registered passkeys",
    unnamed: "Unnamed passkey",
    added: "Added",
    lastUsed: "Last used",
    never: "Never",
    synced: "Synced passkey",
    deviceBound: "Device-bound passkey",
    otherDomain: (rpId: string) =>
      `Registered for ${rpId}; it cannot sign in here.`,
    thisSession: "This session signed in with this passkey.",
    nameLabel: "Name",
    rename: "Save name",
    remove: "Remove",
    lastPasskey: "The last passkey for this domain cannot be removed.",
    addHeading: "Add a passkey",
    addLabel: "Name for the new passkey",
    add: "Add passkey",
    limit: (max: number) =>
      `You can register up to ${max} passkeys.`,
    recoveryHeading: "Recovery codes",
    recoveryIntro: "Each code works once and can register a new passkey if you lose all of yours. Store them offline.",
    recoveryCount: (count: number) =>
      `Unused codes: ${count}`,
    recoveryGenerate: "Create new recovery codes",
    recoveryWarning: "Creating new codes cancels every unused code.",
    recoveryShown: "Save these codes now. OwnMesh will not show them again.",
    currentSession: "This session",
    sessionsHeading: "Signed-in sessions",
    sessionsCount: (count: number) =>
      `Active sessions: ${count}`,
    revokeAll: "Sign out everywhere",
    revokeAllNote: "Ends every session, including this one.",
    signOut: "Sign out",
    pushHeading: "Approval notifications",
    pushIntro: "Get a notification on this device when an operation waits for approval. A notification never shows operation details and cannot approve anything.",
    pushEnable: "Enable notifications",
    pushDisable: "Disable notifications",
    pushUnavailable: "Notifications are not configured on this control plane.",
    pushCount: (count: number) =>
      `Subscribed devices: ${count}`,
  },
  recover: {
    title: "Recover access — OwnMesh",
    eyebrow: "Account recovery",
    heading: "Register a new passkey with a recovery code",
    intro: "Enter one unused recovery code. It registers a passkey on this device and signs out every other session.",
    codeLabel: "Recovery code",
    labelLabel: "Name for the new passkey",
    submit: "Recover access",
    note: "A recovery code works once. After you sign in, create new codes in passkey settings. At the passkey limit, recovery replaces the least recently used passkey.",
  },
  unavailable: {
    title: "OwnMesh temporarily unavailable",
    heading: "OwnMesh is temporarily unavailable",
    body: "The control-plane database could not be reached. Please wait a minute and try again.",
  },
  js: {
    unsupported: "Passkeys are not supported by this browser.",
    waiting: "Waiting for your passkey…",
    dismissed: "Passkey prompt dismissed. Press the button to try again.",
    alreadyRegistered: "This device already has a passkey registered for OwnMesh. Sign in with it instead.",
    blocked: "The browser blocked this passkey request. Make sure you opened the sign-in URL over HTTPS.",
    failed: "Passkey verification failed. Retry from this page.",
    unavailable: "OwnMesh is temporarily unavailable. Wait a moment, then press the button again.",
    unavailableRetry: "OwnMesh is temporarily unavailable. Wait about {seconds} seconds, then press the button again.",
    copied: "Copied",
    copyFailed: "Copy failed. Select the text and copy it manually.",
    saved: "Saved.",
    removed: "Removed.",
    codesReady: "New recovery codes are ready.",
    pushEnabled: "Notifications are on for this device.",
    pushDisabled: "Notifications are off for this device.",
    pushDenied: "This browser blocks notifications for OwnMesh. Allow them in the browser settings.",
    pushUnsupported: "This browser cannot receive web push. On iPhone or iPad, add OwnMesh to the Home Screen first.",
    errors: {
      bootstrap_denied:
        "That one-time owner code was not accepted. Copy it again from the terminal that printed it.",
      owner_already_registered:
        "An owner passkey is already registered. Sign in with it instead of creating a new one.",
      registration_in_progress: "Another registration is already in progress. Wait a moment and retry.",
      owner_auth_unavailable: "Owner sign-in is not configured on this control plane yet.",
      owner_auth_schema_unavailable: "The control-plane database is not migrated yet. Re-run the guided deploy.",
      challenge_expired: "That sign-in request expired. Retry from this page.",
      origin_not_allowed: "This page was loaded from an unexpected origin. Open the sign-in URL directly.",
      request_too_large: "The request was too large. Retry from this page.",
      rate_limited: "Too many attempts. Wait a minute and retry.",
      step_up_required: "Confirm with your passkey first.",
      last_passkey: "The last passkey for this domain cannot be removed.",
      passkey_limit: "You already have the maximum number of passkeys.",
      invalid_label: "Use 1 to 64 visible characters for the name.",
      recovery_code_invalid: "That recovery code is not valid or was already used.",
      unauthorized: "Your session ended. Sign in again.",
      push_unavailable: "Notifications are not configured on this control plane.",
      push_endpoint_rejected: "This push service is not supported.",
      push_limit: "Too many devices are subscribed. Disable one first.",
    },
  },
};

export type AuthMessages = typeof en;

const CATALOGS: Record<AuthLocale, AuthMessages> = { "en-US": en, "ja-JP": ja, "zh-Hans": zh, "ru-RU": ru };

export function authMessages(locale: AuthLocale): AuthMessages {
  return CATALOGS[locale];
}

function localeFromTag(raw: string): AuthLocale | null {
  const tag = raw.trim().toLowerCase().replace(/_/g, "-");
  if (tag === "ja" || tag.startsWith("ja-")) return "ja-JP";
  if (tag === "zh" || tag.startsWith("zh-")) return "zh-Hans";
  if (tag === "ru" || tag.startsWith("ru-")) return "ru-RU";
  if (tag === "en" || tag.startsWith("en-")) return "en-US";
  return null;
}

/** Resolve one of OwnMesh's four UI locales without reflecting input. */
export function authLocale(request: Request): AuthLocale {
  const url = new URL(request.url);
  for (const raw of [url.searchParams.get("ui_locales"), url.searchParams.get("lang")]) {
    if (!raw) continue;
    for (const candidate of raw.split(/[\s,]+/)) {
      const locale = localeFromTag(candidate);
      if (locale) return locale;
    }
  }
  const preferred = (request.headers.get("accept-language") || "").split(",").map((item) => {
    const [tag = "", ...parameters] = item.split(";");
    const quality = parameters.map((param) => param.trim()).find((param) => /^q=/i.test(param));
    const weight = quality === undefined ? 1 : Number(quality.slice(2));
    return { locale: localeFromTag(tag), weight };
  }).filter(({ weight }) => weight > 0 && weight <= 1).sort((a, b) => b.weight - a.weight);
  for (const { locale } of preferred) if (locale) return locale;
  return "en-US";
}
