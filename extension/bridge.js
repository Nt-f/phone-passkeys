// Phone Passkeys - isolated-world bridge.
//
// Relays WebAuthn requests posted by page.js (page world) to the background
// script over a runtime port, and relays the outcome back to the page.
//
// It also answers the background's Permissions Policy questions for nested
// frames: "which of your frame elements holds frame N?" (see policy.js). That
// exchange uses runtime messaging only, so pages can neither see nor forge it.
(() => {
  'use strict';

  const REQ = 'phone-passkeys:request';
  const ACK = 'phone-passkeys:ack';
  const RES = 'phone-passkeys:response';
  const CANCEL = 'phone-passkeys:cancel';
  const STATUS_QUERY = 'phone-passkeys:status-query';
  const STATUS = 'phone-passkeys:status';
  const CONTAINER_QUERY = 'phone-passkeys:container';
  const PORT_NAME = 'phone-passkeys-request';

  const ports = new Map();

  function post(payload) {
    window.postMessage(payload, '*');
  }

  function respond(requestId, payload) {
    post(Object.assign({ type: RES, requestId }, payload));
  }

  function ownOrigin() {
    const o = window.origin;
    return o && o !== 'null' ? o : null;
  }

  function start(requestId, cmd, publicKey) {
    // Sandboxed documents have an opaque origin; WebAuthn is not available to
    // them, so let the browser reject the request the way it normally does.
    if (!ownOrigin()) {
      respond(requestId, { useNative: true });
      return;
    }
    let port;
    try {
      port = browser.runtime.connect({ name: PORT_NAME });
    } catch (e) {
      // The extension is gone (e.g. it was updated while this page was open).
      respond(requestId, { useNative: true });
      return;
    }
    ports.set(requestId, port);
    port.onMessage.addListener((msg) => {
      if (!ports.has(requestId)) return;
      ports.delete(requestId);
      respond(requestId, msg);
      try { port.disconnect(); } catch (e) { /* ignore */ }
    });
    port.onDisconnect.addListener(() => {
      if (!ports.has(requestId)) return;
      ports.delete(requestId);
      // The background went away without answering: fall back to the browser.
      respond(requestId, { useNative: true });
    });
    port.postMessage({ type: 'start', requestId, cmd, publicKey });
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || typeof data !== 'object') return;

    if (data.type === REQ) {
      const requestId = String(data.requestId);
      post({ type: ACK, requestId });
      start(requestId, data.cmd === 'create' ? 'create' : 'get', data.publicKey);
    } else if (data.type === CANCEL) {
      const port = ports.get(String(data.requestId));
      if (port) {
        try { port.postMessage({ type: 'cancel' }); } catch (e) { /* ignore */ }
      }
    } else if (data.type === STATUS_QUERY) {
      const requestId = String(data.requestId);
      browser.runtime.sendMessage({ type: 'hostStatus' }).then(
        (s) => post({ type: STATUS, requestId, available: !!(s && s.installed && s.bluetooth) }),
        () => post({ type: STATUS, requestId, available: false })
      );
    }
  });

  // ------------------------------------------------- Permissions Policy

  // Every frame element in the document, including those inside shadow roots
  // (openOrClosedShadowRoot is Firefox's extension-only accessor).
  function frameElements(root, out = []) {
    for (const el of root.querySelectorAll('*')) {
      const name = el.localName;
      if (name === 'iframe' || name === 'frame' || name === 'object' || name === 'embed') out.push(el);
      let shadow = null;
      try { shadow = el.openOrClosedShadowRoot || el.shadowRoot; } catch (e) { /* ignore */ }
      if (shadow) frameElements(shadow, out);
    }
    return out;
  }

  // What 'src' refers to in the allow attribute: the origin of the src URL;
  // srcdoc and about:blank documents take the embedder's origin.
  function declaredOrigin(el) {
    if (el.hasAttribute('srcdoc')) return ownOrigin();
    const src = el.getAttribute(el.localName === 'object' ? 'data' : 'src');
    if (!src || /^\s*about:/i.test(src)) return ownOrigin();
    return PhonePasskeysPolicy.originOf(src, document.baseURI);
  }

  browser.runtime.onMessage.addListener((msg) => {
    if (!msg || msg.type !== CONTAINER_QUERY || typeof msg.frameId !== 'number') return undefined;
    for (const el of frameElements(document)) {
      let id = -1;
      try { id = browser.runtime.getFrameId(el); } catch (e) { continue; }
      if (id !== msg.frameId) continue;
      return Promise.resolve({
        frameId: browser.runtime.getFrameId(window),
        origin: ownOrigin(),
        allow: el.getAttribute('allow'),
        srcOrigin: declaredOrigin(el),
      });
    }
    return undefined; // not ours: let the frame that holds it answer
  });
})();
