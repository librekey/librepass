// LibrePass WebAuthn Bridge — isolated-world content script.
//
// Relays requests from the MAIN-world page shim to the extension service
// worker. The page origin is taken from this isolated context so a page script
// cannot claim to be acting for a different origin.

(() => {
  const CHANNEL = "librepas-webauthn-v1";
  const REQUEST = "librepas-webauthn-request";
  const RESPONSE = "librepas-webauthn-response";

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    const message = event.data;
    if (
      !message ||
      message.channel !== CHANNEL ||
      message.source !== REQUEST ||
      typeof message.id !== "string"
    ) {
      return;
    }

    const request = {
      type: "librepass-webauthn",
      id: message.id,
      op: message.op,
      options: { ...(message.options || {}), origin: window.location.origin },
    };

    const reply = (response) => {
      window.postMessage(
        { channel: CHANNEL, source: RESPONSE, id: message.id, response },
        "*"
      );
    };

    try {
      chrome.runtime.sendMessage(request, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError || !response) {
          reply({
            id: message.id,
            ok: false,
            error: {
              name: "NotAllowedError",
              message: lastError
                ? `LibrePass extension error: ${lastError.message}`
                : "LibrePass extension returned no response",
            },
          });
          return;
        }
        reply(response);
      });
    } catch (error) {
      reply({
        id: message.id,
        ok: false,
        error: {
          name: "NotAllowedError",
          message: `LibrePass extension context unavailable: ${error}`,
        },
      });
    }
  });
})();
