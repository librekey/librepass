// LibrePass WebAuthn Bridge — MV3 service worker.
//
// Receives WebAuthn requests from content scripts (or the popup for status)
// and forwards them to the native messaging host `com.librepas.webauthn_bridge`
// which talks CTAPHID to the LibrePass TCP bridge.

const NATIVE_HOST = "com.librepas.webauthn_bridge";

let nativePort = null;
let nextId = 0;
/** @type {Map<number, (response: any) => void>} */
const pending = new Map();

function failAll(message) {
  for (const resolve of pending.values()) {
    resolve({
      ok: false,
      error: { name: "NotAllowedError", message },
    });
  }
  pending.clear();
}

function ensurePort() {
  if (nativePort) return nativePort;
  nativePort = chrome.runtime.connectNative(NATIVE_HOST);
  nativePort.onMessage.addListener((message) => {
    if (!message || typeof message !== "object") return;
    const resolve = pending.get(message.id);
    if (!resolve) return;
    pending.delete(message.id);
    resolve(message);
  });
  nativePort.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError;
    nativePort = null;
    failAll(
      err && err.message
        ? `LibrePass native bridge disconnected: ${err.message}`
        : "LibrePass native bridge disconnected"
    );
  });
  return nativePort;
}

/**
 * Send one request to the native host, keeping the page's original id in the
 * reply. Concurrent calls from multiple tabs get unique native ids.
 * @param {{id?: any, op: string, options?: any}} request
 */
function sendToBridge(request) {
  return new Promise((resolve) => {
    const pageId = request.id ?? null;
    const reply = (response) => resolve({ ...response, id: pageId });
    let port;
    try {
      port = ensurePort();
    } catch (error) {
      reply({
        ok: false,
        error: {
          name: "NotAllowedError",
          message: `Cannot start the LibrePass native bridge: ${error}`,
        },
      });
      return;
    }
    if (!port) {
      reply({
        ok: false,
        error: {
          name: "NotAllowedError",
          message: "LibrePass native bridge is not available",
        },
      });
      return;
    }
    const nativeId = ++nextId;
    pending.set(nativeId, reply);
    try {
      port.postMessage({
        id: nativeId,
        op: request.op,
        options: request.options,
      });
    } catch (error) {
      pending.delete(nativeId);
      nativePort = null;
      reply({
        ok: false,
        error: {
          name: "NotAllowedError",
          message: `Cannot send to the LibrePass native bridge: ${error}`,
        },
      });
    }
  });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.type !== "librepass-webauthn") return false;
  sendToBridge(message).then(sendResponse);
  return true;
});
