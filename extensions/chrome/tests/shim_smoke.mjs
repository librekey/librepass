// Minimal DOM-free smoke test for page-shim.js (run with: node tests/shim_smoke.mjs).
// Stubs only what the shim touches: window messaging, location, navigator and
// the WebAuthn interface prototypes.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const listeners = [];
globalThis.window = globalThis;
window.addEventListener = (type, fn) => {
  if (type === "message") listeners.push(fn);
};
window.postMessage = (data) => {
  queueMicrotask(() => {
    for (const fn of [...listeners]) fn({ source: window, data });
  });
};
Object.defineProperty(globalThis, "location", {
  configurable: true,
  value: { origin: "https://example.com" },
});
class PublicKeyCredential {}
class AuthenticatorAttestationResponse {}
class AuthenticatorAssertionResponse {}
Object.defineProperty(globalThis, "PublicKeyCredential", {
  configurable: true,
  value: PublicKeyCredential,
});
globalThis.AuthenticatorAttestationResponse = AuthenticatorAttestationResponse;
globalThis.AuthenticatorAssertionResponse = AuthenticatorAssertionResponse;
const credentials = {
  create: async () => "native-create",
  get: async () => "native-get",
};
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: { credentials },
});

const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
let lastRequest = null;

window.addEventListener("message", (event) => {
  const message = event.data;
  if (!message || message.source !== "librepas-webauthn-request") return;
  lastRequest = message;
  const reply = (response) =>
    window.postMessage({
      channel: message.channel,
      source: "librepas-webauthn-response",
      id: message.id,
      response: { id: message.id, ...response },
    });
  if (message.op === "create") {
    const credId = new Uint8Array(32).fill(1);
    reply({
      ok: true,
      result: {
        id: b64u(credId),
        rawId: b64u(credId),
        type: "public-key",
        authenticatorAttachment: "cross-platform",
        response: {
          clientDataJSON: b64u(new TextEncoder().encode('{"type":"webauthn.create"}')),
          attestationObject: b64u(new Uint8Array([1, 2, 3])),
          transports: ["usb"],
        },
        authenticatorData: b64u(new Uint8Array([4, 5])),
        publicKeyCose: b64u(new Uint8Array([6, 7])),
      },
    });
  } else if (message.op === "get") {
    if (message.options.rpId === "fail.example") {
      reply({ ok: false, error: { name: "InvalidStateError", message: "nope" } });
      return;
    }
    const credId = new Uint8Array(32).fill(2);
    reply({
      ok: true,
      result: {
        id: b64u(credId),
        rawId: b64u(credId),
        type: "public-key",
        authenticatorAttachment: "cross-platform",
        response: {
          clientDataJSON: b64u(new TextEncoder().encode('{"type":"webauthn.get"}')),
          authenticatorData: b64u(new Uint8Array([8, 9])),
          signature: b64u(new Uint8Array([10, 11])),
          userHandle: b64u(new TextEncoder().encode("alice")),
        },
      },
    });
  }
});

const shimUrl = new URL("../page-shim.js", import.meta.url);
vm.runInThisContext(fs.readFileSync(shimUrl, "utf8"));

// Non-WebAuthn calls fall through to the browser implementation.
assert.equal(await navigator.credentials.get({ password: true }), "native-get");
assert.equal(await navigator.credentials.create({ password: {} }), "native-create");

const credential = await navigator.credentials.create({
  publicKey: {
    challenge: new Uint8Array([9, 9, 9]),
    rp: { id: "example.com", name: "Example" },
    user: {
      id: new TextEncoder().encode("alice"),
      name: "alice",
      displayName: "Alice",
    },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    attestation: "none",
  },
});
assert.equal(lastRequest.op, "create");
assert.equal(lastRequest.options.origin, "https://example.com");
assert.equal(lastRequest.options.userId, b64u(Buffer.from("alice")));
assert.equal(lastRequest.options.authenticatorSelection.residentKey, "required");
assert.ok(credential instanceof PublicKeyCredential);
assert.equal(credential.id, b64u(new Uint8Array(32).fill(1)));
assert.equal(credential.rawId.byteLength, 32);
assert.equal(credential.response.attestationObject.byteLength, 3);
assert.deepEqual(credential.response.getTransports(), ["usb"]);
assert.equal(credential.response.getAuthenticatorData().byteLength, 2);
assert.equal(credential.response.getPublicKey().byteLength, 2);
assert.equal(credential.response.getPublicKeyAlgorithm(), -7);
const registrationJson = credential.toJSON();
assert.deepEqual(Object.keys(registrationJson.response), [
  "clientDataJSON",
  "attestationObject",
  "transports",
]);

const assertion = await navigator.credentials.get({
  publicKey: {
    challenge: new Uint8Array([8]),
    rpId: "example.com",
    allowCredentials: [],
    userVerification: "required",
  },
});
assert.ok(assertion instanceof PublicKeyCredential);
assert.equal(new TextDecoder().decode(new Uint8Array(assertion.response.userHandle)), "alice");
assert.equal(
  assertion.toJSON().response.signature,
  b64u(new Uint8Array([10, 11]))
);

await assert.rejects(
  navigator.credentials.get({
    publicKey: { challenge: new Uint8Array([8]), rpId: "fail.example" },
  }),
  (error) => error.name === "InvalidStateError" && error.message === "nope"
);

assert.equal(await PublicKeyCredential.isConditionalMediationAvailable(), false);
assert.equal(
  await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
  true
);
console.log("page-shim smoke test passed");
