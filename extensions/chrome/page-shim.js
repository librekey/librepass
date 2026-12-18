// LibrePass WebAuthn Bridge — MAIN-world page shim.
//
// Overrides navigator.credentials.create/get for WebAuthn (publicKey) calls
// and routes them through the extension content script and native bridge to
// the LibrePass software authenticator. Calls for other credential types are
// delegated to the browser's original implementation.

(() => {
  "use strict";
  if (window.__librepassWebauthnShim) return;
  window.__librepassWebauthnShim = { version: "0.1.0" };

  const CHANNEL = "librepas-webauthn-v1";
  const REQUEST = "librepas-webauthn-request";
  const RESPONSE = "librepas-webauthn-response";

  /** @type {Map<string, (response: any) => void>} */
  const pending = new Map();
  let counter = 0;

  // ---- base64url / BufferSource helpers ---------------------------------

  function toBytes(value) {
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    if (Array.isArray(value)) return Uint8Array.from(value);
    return new Uint8Array(0);
  }

  function bytesToB64url(bytes) {
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64urlToBytes(value) {
    const base64 = String(value).replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
    return out;
  }

  function b64urlToArrayBuffer(value) {
    const bytes = b64urlToBytes(value);
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  }

  function pickDefined(object) {
    for (const key of Object.keys(object)) {
      if (object[key] === undefined) delete object[key];
    }
    return object;
  }

  // ---- option serialization ---------------------------------------------

  function serializeDescriptor(descriptor) {
    if (!descriptor || descriptor.id == null) return null;
    const out = {
      type: descriptor.type || "public-key",
      id: bytesToB64url(toBytes(descriptor.id)),
    };
    if (descriptor.transports) out.transports = Array.from(descriptor.transports);
    return out;
  }

  function serializeCreationOptions(publicKey) {
    const rp = publicKey.rp || {};
    const user = publicKey.user || {};
    const selection = publicKey.authenticatorSelection || {};
    return pickDefined({
      origin: window.location.origin,
      rpId: rp.id,
      rpName: rp.name,
      userId: bytesToB64url(toBytes(user.id)),
      userName: user.name || "",
      userDisplayName: user.displayName || "",
      challenge: bytesToB64url(toBytes(publicKey.challenge)),
      pubKeyCredParams: Array.from(publicKey.pubKeyCredParams || [], (param) => ({
        type: param.type,
        alg: param.alg,
      })),
      excludeCredentials: Array.from(publicKey.excludeCredentials || [])
        .map(serializeDescriptor)
        .filter(Boolean),
      authenticatorSelection: pickDefined({
        residentKey: selection.residentKey,
        requireResidentKey: selection.requireResidentKey,
        userVerification: selection.userVerification,
        authenticatorAttachment: selection.authenticatorAttachment,
      }),
      attestation: publicKey.attestation || "none",
      timeout: publicKey.timeout,
    });
  }

  function serializeRequestOptions(publicKey, mediation) {
    return pickDefined({
      origin: window.location.origin,
      rpId: publicKey.rpId,
      challenge: bytesToB64url(toBytes(publicKey.challenge)),
      allowCredentials: Array.from(publicKey.allowCredentials || [])
        .map(serializeDescriptor)
        .filter(Boolean),
      userVerification: publicKey.userVerification,
      mediation,
      timeout: publicKey.timeout,
    });
  }

  // ---- response object construction -------------------------------------

  function makeError(error) {
    const name = (error && error.name) || "NotAllowedError";
    const message = (error && error.message) || "LibrePass WebAuthn request failed";
    if (name === "TypeError") return new TypeError(message);
    return new DOMException(message, name);
  }

  function makeAttestationResponse(data) {
    const proto = window.AuthenticatorAttestationResponse
      ? window.AuthenticatorAttestationResponse.prototype
      : Object.prototype;
    const response = Object.create(proto);
    const transports = Array.isArray(data.response.transports)
      ? data.response.transports.slice()
      : ["usb"];
    Object.defineProperties(response, {
      clientDataJSON: {
        value: b64urlToArrayBuffer(data.response.clientDataJSON),
        enumerable: true,
      },
      attestationObject: {
        value: b64urlToArrayBuffer(data.response.attestationObject),
        enumerable: true,
      },
    });
    Object.defineProperties(response, {
      getTransports: {
        value: () => transports.slice(),
        configurable: true,
      },
      getAuthenticatorData: {
        value: () =>
          data.authenticatorData
            ? b64urlToArrayBuffer(data.authenticatorData)
            : new ArrayBuffer(0),
        configurable: true,
      },
      getPublicKey: {
        value: () =>
          data.publicKeyCose ? b64urlToArrayBuffer(data.publicKeyCose) : null,
        configurable: true,
      },
      getPublicKeyAlgorithm: {
        value: () => -7,
        configurable: true,
      },
    });
    return response;
  }

  function makeAssertionResponse(data) {
    const proto = window.AuthenticatorAssertionResponse
      ? window.AuthenticatorAssertionResponse.prototype
      : Object.prototype;
    const response = Object.create(proto);
    Object.defineProperties(response, {
      clientDataJSON: {
        value: b64urlToArrayBuffer(data.response.clientDataJSON),
        enumerable: true,
      },
      authenticatorData: {
        value: b64urlToArrayBuffer(data.response.authenticatorData),
        enumerable: true,
      },
      signature: {
        value: b64urlToArrayBuffer(data.response.signature),
        enumerable: true,
      },
      userHandle: {
        value:
          data.response.userHandle == null
            ? null
            : b64urlToArrayBuffer(data.response.userHandle),
        enumerable: true,
      },
    });
    return response;
  }

  function credentialToJson(data, kind) {
    const base = {
      id: data.id,
      rawId: data.id,
      type: data.type || "public-key",
      authenticatorAttachment: data.authenticatorAttachment || "cross-platform",
      clientExtensionResults: {},
    };
    if (kind === "create") {
      base.response = {
        clientDataJSON: data.response.clientDataJSON,
        attestationObject: data.response.attestationObject,
        transports: Array.isArray(data.response.transports)
          ? data.response.transports.slice()
          : ["usb"],
      };
    } else {
      base.response = {
        clientDataJSON: data.response.clientDataJSON,
        authenticatorData: data.response.authenticatorData,
        signature: data.response.signature,
        userHandle: data.response.userHandle ?? null,
      };
    }
    return base;
  }

  function makeCredential(data, kind) {
    const proto = window.PublicKeyCredential
      ? window.PublicKeyCredential.prototype
      : Object.prototype;
    const credential = Object.create(proto);
    Object.defineProperties(credential, {
      id: { value: data.id, enumerable: true },
      rawId: {
        value: b64urlToArrayBuffer(data.rawId || data.id),
        enumerable: true,
      },
      type: { value: data.type || "public-key", enumerable: true },
      authenticatorAttachment: {
        value: data.authenticatorAttachment || "cross-platform",
        enumerable: true,
      },
      response: {
        value:
          kind === "create"
            ? makeAttestationResponse(data)
            : makeAssertionResponse(data),
        enumerable: true,
      },
    });
    Object.defineProperties(credential, {
      getClientExtensionResults: {
        value: () => ({}),
        configurable: true,
      },
      toJSON: {
        value: () => credentialToJson(data, kind),
        configurable: true,
      },
    });
    return credential;
  }

  // ---- bridge transport --------------------------------------------------

  function requestBridge(op, options, kind, timeoutMs, signal) {
    return new Promise((resolve, reject) => {
      const id = `lp-${Date.now()}-${++counter}-${Math.random().toString(36).slice(2, 8)}`;
      let settled = false;
      let timer = null;
      let onAbort = null;

      const finish = (callback) => {
        if (settled) return;
        settled = true;
        if (timer !== null) clearTimeout(timer);
        if (signal && onAbort) signal.removeEventListener("abort", onAbort);
        pending.delete(id);
        callback();
      };

      if (signal && signal.aborted) {
        reject(new DOMException("The operation was aborted.", "AbortError"));
        return;
      }

      const waitMs = Math.max(1000, (timeoutMs || 120000) + 5000);
      timer = setTimeout(() => {
        finish(() =>
          reject(
            new DOMException(
              "LibrePass WebAuthn request timed out waiting for the extension bridge",
              "NotAllowedError"
            )
          )
        );
      }, waitMs);

      if (signal) {
        onAbort = () => {
          finish(() =>
            reject(new DOMException("The operation was aborted.", "AbortError"))
          );
        };
        signal.addEventListener("abort", onAbort, { once: true });
      }

      pending.set(id, (response) => {
        finish(() => {
          if (response && response.ok) {
            try {
              resolve(makeCredential(response.result, kind));
            } catch (error) {
              reject(error);
            }
          } else {
            reject(makeError(response && response.error));
          }
        });
      });

      try {
        window.postMessage(
          { channel: CHANNEL, source: REQUEST, id, op, options },
          "*"
        );
      } catch (error) {
        finish(() => reject(error));
      }
    });
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    const message = event.data;
    if (
      !message ||
      message.channel !== CHANNEL ||
      message.source !== RESPONSE ||
      typeof message.id !== "string"
    ) {
      return;
    }
    const resolve = pending.get(message.id);
    if (!resolve) return;
    resolve(message.response);
  });

  // ---- navigator.credentials patching -----------------------------------

  const credentials = navigator.credentials;

  if (credentials && typeof credentials.create === "function") {
    const originalCreate = credentials.create.bind(credentials);
    Object.defineProperty(credentials, "create", {
      configurable: true,
      writable: true,
      value(options) {
        if (!options || !options.publicKey) return originalCreate(options);
        try {
          return requestBridge(
            "create",
            serializeCreationOptions(options.publicKey),
            "create",
            options.publicKey.timeout,
            options.signal
          );
        } catch (error) {
          return Promise.reject(error);
        }
      },
    });
  }

  if (credentials && typeof credentials.get === "function") {
    const originalGet = credentials.get.bind(credentials);
    Object.defineProperty(credentials, "get", {
      configurable: true,
      writable: true,
      value(options) {
        if (!options || !options.publicKey) return originalGet(options);
        try {
          return requestBridge(
            "get",
            serializeRequestOptions(options.publicKey, options.mediation),
            "get",
            options.publicKey.timeout,
            options.signal
          );
        } catch (error) {
          return Promise.reject(error);
        }
      },
    });
  }

  // Passkey-focused capability hints: this authenticator is user-verifying;
  // conditional mediation (autofill) is not supported by the bridge, so sites
  // fall back to an explicit passkey button.
  if (window.PublicKeyCredential) {
    const hints = {
      isUserVerifyingPlatformAuthenticatorAvailable: () => Promise.resolve(true),
      isConditionalMediationAvailable: () => Promise.resolve(false),
    };
    for (const [name, fn] of Object.entries(hints)) {
      try {
        Object.defineProperty(window.PublicKeyCredential, name, {
          configurable: true,
          value: fn,
        });
      } catch (_) {
        // The static method is not configurable in this browser; the shim's
        // create/get overrides still work.
      }
    }
  }
})();