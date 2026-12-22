// Phone Passkeys - page-world script.
//
// Runs inside the web page's own JavaScript world (manifest `world: "MAIN"`)
// so it can replace navigator.credentials.get() / create() for WebAuthn
// requests. Intercepted requests are forwarded (via window.postMessage) to
// bridge.js, which lives in the extension's isolated world and relays them to
// the background script. The background script performs the ceremony with a
// phone over the hybrid transport (QR code + BLE proximity + tunnel) through a
// native messaging host, and the resulting credential comes back the same way.
//
// Anything we do not handle (conditional/autofill mediation, requests only a
// security key can answer, non-WebAuthn credentials) is passed straight through to the browser's own implementation.
(() => {
  'use strict';

  if (!window.isSecureContext) return;
  if (typeof CredentialsContainer === 'undefined' || typeof PublicKeyCredential === 'undefined') return;

  // When true, PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
  // resolves true so that sites offer passkey sign-in / passkey creation even
  // though Linux has no built-in platform authenticator. The phone fills that
  // role. The claim is only made while the native host is installed and
  // Bluetooth works; otherwise the browser's own answer is returned.
  const CLAIM_PLATFORM_AUTHENTICATOR = true;

  const REQ = 'phone-passkeys:request';
  const ACK = 'phone-passkeys:ack';
  const RES = 'phone-passkeys:response';
  const CANCEL = 'phone-passkeys:cancel';
  const STATUS_QUERY = 'phone-passkeys:status-query';
  const STATUS = 'phone-passkeys:status';
  // If the bridge does not acknowledge a request this quickly, it is not there
  // (e.g. the extension was removed or updated): use the browser's own flow.
  const ACK_TIMEOUT_MS = 2000;
  const STATUS_TIMEOUT_MS = 1500;
  // Firefox refuses WebAuthn at once unless the tab is in the focused window.
  // After our dialog closes the focus takes a moment to come back (or the user
  // has to click), so a refusal this quick is retried for a while.
  const HANDOFF_REFUSAL_MS = 150;
  const HANDOFF_RETRY_MS = 100;
  const HANDOFF_LIMIT_MS = 15000;

  const proto = CredentialsContainer.prototype;
  // If this script already ran in this document (Firefox can inject content
  // scripts again, e.g. when the extension is updated), keep the first
  // wrappers: wrapping them again would make the "native" fallback point at
  // the wrapper. The earlier copy keeps working through the new bridge, which
  // speaks the same messages.
  const INSTALLED = Symbol.for('phone-passkeys.wrapper');
  if (proto.get && proto.get[INSTALLED]) return;
  const nativeGet = proto.get;
  const nativeCreate = proto.create;
  const nativeGetClientCapabilities = PublicKeyCredential.getClientCapabilities;
  const nativeIsUvpaa = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;

  // ---------------------------------------------------------------- helpers

  function bytesToBase64Url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlToBuffer(str) {
    if (typeof str !== 'string') return null;
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function isBufferSource(v) {
    return v instanceof ArrayBuffer || ArrayBuffer.isView(v);
  }

  function bufferSourceToBytes(v) {
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  }

  // Converts a PublicKeyCredential{Creation,Request}Options dictionary into the
  // WebAuthn JSON form (every BufferSource becomes a base64url string).
  function toJsonOptions(value) {
    if (value === null || value === undefined) return value;
    if (isBufferSource(value)) return bytesToBase64Url(bufferSourceToBytes(value));
    if (Array.isArray(value)) return value.map(toJsonOptions);
    const t = typeof value;
    if (t === 'function' || t === 'symbol') return undefined;
    if (t === 'object') {
      const out = {};
      for (const key of Object.keys(value)) {
        const v = toJsonOptions(value[key]);
        if (v !== undefined) out[key] = v;
      }
      return out;
    }
    return value;
  }

  function domException(message, name) {
    return new DOMException(message, name);
  }

  function defineAttributes(obj, attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      Object.defineProperty(obj, k, { value: v, enumerable: true, configurable: true, writable: false });
    }
  }

  function defineMethods(obj, methods) {
    for (const [k, v] of Object.entries(methods)) {
      Object.defineProperty(obj, k, { value: v, enumerable: false, configurable: true, writable: true });
    }
  }

  // Client extension outputs arrive as WebAuthn JSON; turn the binary members
  // back into ArrayBuffers the way getClientExtensionResults() returns them.
  function decodeExtensionOutputs(json) {
    const out = {};
    if (!json || typeof json !== 'object') return out;
    for (const [k, v] of Object.entries(json)) out[k] = v;
    if (json.prf && typeof json.prf === 'object') {
      out.prf = {};
      if (json.prf.enabled !== undefined) out.prf.enabled = json.prf.enabled;
      if (json.prf.results) {
        out.prf.results = { first: base64UrlToBuffer(json.prf.results.first) };
        if (json.prf.results.second !== undefined) {
          out.prf.results.second = base64UrlToBuffer(json.prf.results.second);
        }
      }
    }
    if (json.hmacGetSecret && typeof json.hmacGetSecret === 'object') {
      out.hmacGetSecret = { output1: base64UrlToBuffer(json.hmacGetSecret.output1) };
      if (json.hmacGetSecret.output2 !== undefined) {
        out.hmacGetSecret.output2 = base64UrlToBuffer(json.hmacGetSecret.output2);
      }
    }
    if (json.largeBlob && typeof json.largeBlob === 'object') {
      out.largeBlob = Object.assign({}, json.largeBlob);
      if (typeof json.largeBlob.blob === 'string') {
        out.largeBlob.blob = base64UrlToBuffer(json.largeBlob.blob);
      }
    }
    return out;
  }

  // Builds an object that walks and talks like a PublicKeyCredential from the
  // WebAuthn JSON (RegistrationResponseJSON / AuthenticationResponseJSON)
  // produced by the native host. Pages cannot construct real
  // PublicKeyCredential instances, so we create objects with the right
  // prototypes and own properties; instanceof checks and every accessor used by
  // common libraries (SimpleWebAuthn, webauthn-json, ...) work on them.
  function buildCredential(cmd, c) {
    if (!c || typeof c !== 'object' || !c.response) throw new Error('empty credential');
    const r = c.response;
    const clientDataJSON = base64UrlToBuffer(r.clientDataJSON);
    const authenticatorData = base64UrlToBuffer(r.authenticatorData);
    let response;
    if (cmd === 'create') {
      const transports = Array.isArray(r.transports) ? r.transports.slice() : ['hybrid'];
      const publicKey = r.publicKey ? base64UrlToBuffer(r.publicKey) : null;
      const alg = typeof r.publicKeyAlgorithm === 'number' ? r.publicKeyAlgorithm : -7;
      response = Object.create(AuthenticatorAttestationResponse.prototype);
      defineAttributes(response, {
        clientDataJSON,
        attestationObject: base64UrlToBuffer(r.attestationObject),
      });
      defineMethods(response, {
        getTransports() { return transports.slice(); },
        getAuthenticatorData() { return authenticatorData; },
        getPublicKey() { return publicKey; },
        getPublicKeyAlgorithm() { return alg; },
      });
    } else {
      response = Object.create(AuthenticatorAssertionResponse.prototype);
      defineAttributes(response, {
        clientDataJSON,
        authenticatorData,
        signature: base64UrlToBuffer(r.signature),
        userHandle: r.userHandle ? base64UrlToBuffer(r.userHandle) : null,
      });
    }

    const extensionResults = decodeExtensionOutputs(c.clientExtensionResults);
    const json = JSON.parse(JSON.stringify(c));
    if (!json.clientExtensionResults) json.clientExtensionResults = {};
    if (!json.authenticatorAttachment) json.authenticatorAttachment = 'cross-platform';

    const cred = Object.create(PublicKeyCredential.prototype);
    defineAttributes(cred, {
      id: c.id,
      rawId: base64UrlToBuffer(c.rawId),
      type: 'public-key',
      response,
      authenticatorAttachment: c.authenticatorAttachment || 'cross-platform',
    });
    defineMethods(cred, {
      getClientExtensionResults() { return extensionResults; },
      toJSON() { return JSON.parse(JSON.stringify(json)); },
    });
    return cred;
  }

  // ------------------------------------------------------------ messaging

  const pending = new Map();
  const acked = new Set();
  const statusWaiters = new Map();
  let counter = 0;

  const newId = () => `${Date.now().toString(36)}-${(++counter).toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || typeof data !== 'object') return;
    if (data.type === ACK) {
      if (pending.has(data.requestId)) acked.add(data.requestId);
    } else if (data.type === RES) {
      const settle = pending.get(data.requestId);
      if (!settle) return;
      pending.delete(data.requestId);
      acked.delete(data.requestId);
      settle(data);
    } else if (data.type === STATUS) {
      const settle = statusWaiters.get(data.requestId);
      if (!settle) return;
      statusWaiters.delete(data.requestId);
      settle(data.available === true);
    }
  });

  // Whether the native host is installed and has Bluetooth, asked once per
  // document (the background caches the answer across documents).
  let hostAvailablePromise = null;
  function hostAvailable() {
    if (!hostAvailablePromise) {
      hostAvailablePromise = new Promise((resolve) => {
        const requestId = newId();
        const timer = setTimeout(() => {
          statusWaiters.delete(requestId);
          hostAvailablePromise = null; // no answer is not a "no": ask again next time
          resolve(false);
        }, STATUS_TIMEOUT_MS);
        statusWaiters.set(requestId, (available) => { clearTimeout(timer); resolve(available); });
        window.postMessage({ type: STATUS_QUERY, requestId }, '*');
      });
    }
    return hostAvailablePromise;
  }

  async function callNative(cmd, thisArg, options, afterDialog) {
    const native = cmd === 'get' ? nativeGet : nativeCreate;
    const giveUpAt = Date.now() + HANDOFF_LIMIT_MS;
    for (;;) {
      const startedAt = Date.now();
      try {
        return await native.call(thisArg, options);
      } catch (e) {
        const now = Date.now();
        const refused = e && e.name === 'NotAllowedError' && now - startedAt < HANDOFF_REFUSAL_MS;
        if (!afterDialog || !refused || now > giveUpAt) throw e;
      }
      await new Promise((r) => setTimeout(r, HANDOFF_RETRY_MS));
    }
  }

  function requestViaPhone(cmd, options, thisArg) {
    const publicKey = toJsonOptions(options.publicKey);
    const signal = options.signal;
    const requestId = newId();

    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(signal.reason || domException('The operation was aborted.', 'AbortError'));
        return;
      }
      const onAbort = () => {
        if (!pending.has(requestId)) return;
        pending.delete(requestId);
        acked.delete(requestId);
        window.postMessage({ type: CANCEL, requestId }, '*');
        reject(signal.reason || domException('The operation was aborted.', 'AbortError'));
      };
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      const ackTimer = setTimeout(() => {
        if (!pending.has(requestId) || acked.has(requestId)) return;
        // Nobody is listening: hand the request to the browser.
        pending.get(requestId)({ useNative: true });
        pending.delete(requestId);
      }, ACK_TIMEOUT_MS);

      pending.set(requestId, (msg) => {
        clearTimeout(ackTimer);
        if (signal) signal.removeEventListener('abort', onAbort);
        if (msg.useNative) {
          resolve(callNative(cmd, thisArg, options, msg.afterDialog === true));
          return;
        }
        if (msg.error) {
          reject(domException(
            msg.error.message || 'The operation either timed out or was not allowed.',
            msg.error.name || 'NotAllowedError'
          ));
          return;
        }
        try {
          resolve(buildCredential(cmd, msg.credential));
        } catch (e) {
          reject(domException(`Phone Passkeys could not build the credential: ${e && e.message}`, 'UnknownError'));
        }
      });

      window.postMessage({ type: REQ, requestId, cmd, publicKey }, '*');
    });
  }

  // -------------------------------------------------------------- overrides

  const KEY_TRANSPORTS = ['usb', 'nfc', 'ble', 'smart-card'];
  const nonEmptyArray = (v) => Array.isArray(v) && v.length > 0;

  // Whether the site only accepts a security key, so that offering a phone
  // would be a dead end. The browser handles those requests itself.
  // Signals: the `hints` member and, when signing in, the transports recorded
  // for every allowed credential. A credential known to live on a phone wins
  // over the hint, which is only a preference.
  function securityKeyOnly(publicKey) {
    const hinted = nonEmptyArray(publicKey.hints)
      && publicKey.hints.includes('security-key')
      && !publicKey.hints.some((h) => h === 'hybrid' || h === 'client-device');
    const allowed = publicKey.allowCredentials;
    if (!nonEmptyArray(allowed)) return hinted;
    const transports = allowed.map((c) => (c && nonEmptyArray(c.transports) ? c.transports : null));
    if (transports.every((t) => t && t.every((x) => KEY_TRANSPORTS.includes(x)))) return true;
    return hinted && !transports.some((t) => t && t.some((x) => x === 'hybrid' || x === 'internal'));
  }

  function shouldIntercept(options) {
    return !!(options && typeof options === 'object' && options.publicKey
      && options.mediation !== 'conditional' && !securityKeyOnly(options.publicKey));
  }

  const wrappedGet = function get(options) {
    if (!shouldIntercept(options)) return nativeGet.apply(this, arguments);
    return requestViaPhone('get', options, this);
  };
  const wrappedCreate = function create(options) {
    if (!shouldIntercept(options)) return nativeCreate.apply(this, arguments);
    return requestViaPhone('create', options, this);
  };
  Object.defineProperty(wrappedGet, INSTALLED, { value: true });
  Object.defineProperty(proto, 'get', { configurable: true, enumerable: true, writable: true, value: wrappedGet });
  Object.defineProperty(proto, 'create', { configurable: true, enumerable: true, writable: true, value: wrappedCreate });

  if (CLAIM_PLATFORM_AUTHENTICATOR) {
    PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async function isUserVerifyingPlatformAuthenticatorAvailable() {
      if (await hostAvailable()) return true;
      return typeof nativeIsUvpaa === 'function' ? nativeIsUvpaa.call(PublicKeyCredential) : false;
    };
  }

  PublicKeyCredential.getClientCapabilities = async function getClientCapabilities() {
    let caps = {};
    try {
      if (typeof nativeGetClientCapabilities === 'function') {
        caps = await nativeGetClientCapabilities.call(PublicKeyCredential);
      }
    } catch (e) { /* ignore */ }
    if (!(await hostAvailable())) return caps;
    const extra = { hybridTransport: true, relatedOrigins: true };
    if (CLAIM_PLATFORM_AUTHENTICATOR) {
      extra.passkeyPlatformAuthenticator = true;
      extra.userVerifyingPlatformAuthenticator = true;
    }
    return Object.assign({}, caps, extra);
  };
})();
