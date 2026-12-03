/**
 * Browser script for every control-plane page that needs one, served as the
 * hashed built-in asset `/assets/passkey.<hash>.js` (see auth-assets.ts).
 *
 * One file serves every page; behaviour is keyed off `data-*` hooks:
 *   form[data-passkey-form]   WebAuthn ceremony: data-mode=register|authenticate,
 *                             data-endpoint (POSTs <endpoint>/options then /verify),
 *                             data-fields (inputs sent as JSON), and
 *                             data-after=redirect|reload|submit (submit re-sends the
 *                             form natively once the passkey step-up succeeded)
 *   form[data-json-action]    POST the data-fields as JSON to data-endpoint, then reload
 *   form[data-recovery-form]  POST to data-endpoint and list the returned codes
 *   button[data-push]         enable|disable Web Push for this browser
 *   button[data-copy-target]  copy an element's text to the clipboard
 *   [data-status]             role="status" live region
 * Data comes only from the inert `<script type="application/json" id="auth-data">`
 * block. This source must not contain backticks, `${`, or any console call: it is
 * embedded as a raw string and linted line by line.
 */
export const AUTH_CLIENT_JS = String.raw`(() => {
  "use strict";

  let data = {};
  try {
    const block = document.getElementById("auth-data");
    data = (block && JSON.parse(block.textContent || "{}")) || {};
  } catch (_ignored) {
    data = {};
  }
  const S = data.strings || {};
  const statusEl = document.querySelector("[data-status]");
  const say = (text) => {
    if (statusEl) statusEl.textContent = text || "";
  };

  // Every navigation target that came from the server goes through here:
  // same-origin absolute paths only, never "//host", "/\host", or paths the
  // URL parser would rewrite (tab and newline are stripped from URLs).
  const safeRedirect = (value) => {
    if (typeof value !== "string" || value.charAt(0) !== "/") return "/";
    if (value.charAt(1) === "/" || value.charAt(1) === "\\") return "/";
    if (/[\u0000-\u001F\u007F\\]/.test(value)) return "/";
    try {
      const url = new URL(value, location.origin);
      if (url.origin !== location.origin || url.pathname.indexOf("//") === 0) return "/";
    } catch (_invalid) {
      return "/";
    }
    return value;
  };

  const explain = (err) => {
    const name = err && err.name;
    if (name === "NotAllowedError" || name === "AbortError") return S.dismissed;
    if (name === "InvalidStateError") return S.alreadyRegistered;
    if (name === "SecurityError") return S.blocked;
    const known = S.errors || {};
    const code = err && err.message;
    if (typeof code === "string" && Object.prototype.hasOwnProperty.call(known, code)) {
      return known[code];
    }
    // A transient outage is not a failed verification: the request may not
    // have reached the passkey step at all, and pressing the button again works.
    if (err && err.status === 503) {
      const wait = err.retryAfter;
      return wait && S.unavailableRetry ? S.unavailableRetry.replace("{seconds}", String(wait)) : S.unavailable;
    }
    return S.failed;
  };
  // Delta-seconds only (an HTTP-date falls back to the generic hint), bounded
  // so a hostile or broken header cannot render an absurd wait.
  const retryAfterSeconds = (response, payload) => {
    const header = (response.headers.get("retry-after") || "").trim();
    const raw = /^[0-9]{1,6}$/.test(header) ? Number(header) : payload && payload.retry_after;
    if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1) return 0;
    return Math.min(raw, 3600);
  };

  const fromBase64Url = (text) => {
    const padded = text + "=".repeat((4 - (text.length % 4)) % 4);
    const raw = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes.buffer;
  };
  const toBase64Url = (buffer) => {
    let raw = "";
    for (const byte of new Uint8Array(buffer)) raw += String.fromCharCode(byte);
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const creationOptions = (o) => ({
    ...o,
    challenge: fromBase64Url(o.challenge),
    user: { ...o.user, id: fromBase64Url(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: fromBase64Url(c.id) })),
  });
  const requestOptions = (o) => ({
    ...o,
    challenge: fromBase64Url(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: fromBase64Url(c.id) })),
  });
  const credentialJson = (c) => {
    if (typeof c.toJSON === "function") return c.toJSON();
    const r = c.response;
    const base = {
      id: c.id,
      rawId: toBase64Url(c.rawId),
      type: c.type,
      authenticatorAttachment: c.authenticatorAttachment || undefined,
      clientExtensionResults: c.getClientExtensionResults(),
    };
    if (r.attestationObject) {
      return {
        ...base,
        response: {
          clientDataJSON: toBase64Url(r.clientDataJSON),
          attestationObject: toBase64Url(r.attestationObject),
          transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
        },
      };
    }
    return {
      ...base,
      response: {
        clientDataJSON: toBase64Url(r.clientDataJSON),
        authenticatorData: toBase64Url(r.authenticatorData),
        signature: toBase64Url(r.signature),
        userHandle: r.userHandle ? toBase64Url(r.userHandle) : undefined,
      },
    };
  };
  const postJson = async (path, body) => {
    const response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    let payload = {};
    try {
      payload = await response.json();
    } catch (_notJson) {
      payload = {};
    }
    if (!response.ok) {
      const failure = new Error(payload.error || "request_failed");
      failure.status = response.status;
      failure.retryAfter = retryAfterSeconds(response, payload);
      throw failure;
    }
    return payload;
  };
  const fields = (form) => {
    const body = {};
    for (const name of (form.dataset.fields || "").split(" ")) {
      const input = name && form.elements[name];
      if (input) body[name] = input.value;
    }
    return body;
  };
  const busy = (form, on) => {
    for (const button of form.querySelectorAll("button")) button.disabled = on;
  };

  const ceremony = async (form) => {
    const register = form.dataset.mode === "register";
    const endpoint = form.dataset.endpoint;
    const options = await postJson(endpoint + "/options", fields(form));
    const credential = register
      ? await navigator.credentials.create({ publicKey: creationOptions(options.options) })
      : await navigator.credentials.get({ publicKey: requestOptions(options.options) });
    if (!credential) throw new Error("passkey_cancelled");
    return postJson(endpoint + "/verify", credentialJson(credential));
  };

  for (const form of document.querySelectorAll("form[data-passkey-form]")) {
    form.addEventListener("submit", async (event) => {
      if (form.dataset.fresh === "1") return;
      event.preventDefault();
      if (!window.PublicKeyCredential) {
        say(S.unsupported);
        return;
      }
      const submitter = event.submitter;
      busy(form, true);
      say(S.waiting);
      try {
        const verified = await ceremony(form);
        const after = form.dataset.after;
        if (after === "reload") {
          location.reload();
        } else if (after === "submit") {
          form.dataset.fresh = "1";
          if (submitter && submitter.name) {
            const choice = document.createElement("input");
            choice.type = "hidden";
            choice.name = submitter.name;
            choice.value = submitter.value;
            form.appendChild(choice);
          }
          form.submit();
        } else {
          location.assign(safeRedirect(verified.redirect));
        }
      } catch (err) {
        say(explain(err));
        busy(form, false);
      }
    });
  }

  for (const form of document.querySelectorAll("form[data-json-action]")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      busy(form, true);
      try {
        await postJson(form.dataset.endpoint, fields(form));
        say(S.saved);
        location.reload();
      } catch (err) {
        say(explain(err));
        busy(form, false);
      }
    });
  }

  for (const form of document.querySelectorAll("form[data-recovery-form]")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      busy(form, true);
      try {
        const result = await postJson(form.dataset.endpoint, {});
        const list = document.getElementById("recovery-codes");
        if (list) {
          list.textContent = "";
          for (const code of result.codes || []) {
            const item = document.createElement("li");
            item.textContent = String(code);
            list.appendChild(item);
          }
          list.hidden = false;
        }
        say(S.codesReady);
      } catch (err) {
        say(explain(err));
      }
      busy(form, false);
    });
  }

  if (data.approvalApp === true && "serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => undefined);
  }

  const pushKey = typeof data.vapidPublicKey === "string" ? data.vapidPublicKey : "";
  for (const button of document.querySelectorAll("button[data-push]")) {
    button.addEventListener("click", async () => {
      const disabling = button.dataset.push === "disable";
      if (!("serviceWorker" in navigator) || !("PushManager" in window) || !pushKey ||
          (!disabling && !("Notification" in window))) {
        say(S.pushUnsupported);
        return;
      }
      button.disabled = true;
      try {
        const registration = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
        await navigator.serviceWorker.ready;
        const existing = await registration.pushManager.getSubscription();
        if (disabling) {
          if (existing) {
            await postJson("/settings/push/unsubscribe", { endpoint: existing.endpoint });
            await existing.unsubscribe();
          }
          say(S.pushDisabled);
        } else {
          if ((await Notification.requestPermission()) !== "granted") throw new Error("push_denied");
          const subscription = existing || await registration.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey: fromBase64Url(pushKey),
          });
          await postJson("/settings/push/subscribe", subscription.toJSON());
          say(S.pushEnabled);
        }
      } catch (err) {
        say(err && err.message === "push_denied" ? S.pushDenied : explain(err));
      }
      button.disabled = false;
    });
  }

  // NOTIF-INV-4: a decision page closes its own notification locally; the
  // server never sends a silent push to retract one.
  const tag = typeof data.notificationTag === "string" ? data.notificationTag : "";
  if (tag && "serviceWorker" in navigator) {
    navigator.serviceWorker.getRegistration("/").then((registration) => {
      if (!registration) return null;
      return registration.getNotifications({ tag }).then((items) => {
        for (const item of items) item.close();
      });
    }).catch(() => null);
  }

  for (const copyButton of document.querySelectorAll("button[data-copy-target]")) {
    copyButton.addEventListener("click", async () => {
      const source = document.getElementById(copyButton.dataset.copyTarget);
      try {
        await navigator.clipboard.writeText(((source && source.textContent) || "").trim());
        say(S.copied);
      } catch (_denied) {
        say(S.copyFailed);
      }
    });
  }
})();
`;
