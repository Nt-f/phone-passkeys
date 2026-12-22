// Phone Passkeys - background script.
//
// Owns the lifecycle of one WebAuthn request at a time:
//   content bridge  --(runtime port)-->  background  --(native messaging)-->  host
//                                           |
//                                           +--(runtime port)--> dialog window (QR code UI)
//
// The origin used for the ceremony is taken from the port sender (the browser's
// own view of the frame), never from page-supplied data, so a page can only
// obtain credentials for its own origin.
'use strict';

const HOST_NAME = 'phone_passkeys_host';
const REQUEST_PORT = 'phone-passkeys-request';
const DIALOG_PORT = 'phone-passkeys-dialog';
const DIALOG_WIDTH = 460;
const DIALOG_HEIGHT = 760;
const ERROR_LINGER_MS = 7000;
const NATIVE_DISCONNECT_GRACE_MS = 1500;
// How long the browser's own prompt waits for the host to let go of the keys.
const HANDOFF_GRACE_MS = 1200;
// The dialog opens once the host has said something, or after this delay, so a
// missing host (request handed back to the browser) does not flash a window.
const DIALOG_DELAY_MS = 400;
// The host gives up after at most 10 minutes; if it never answers (crash,
// dropped message), the request still ends.
const REQUEST_WATCHDOG_MS = 11 * 60 * 1000;
// How long a host status probe is reused for page capability queries.
const STATUS_TTL_OK_MS = 5 * 60 * 1000;
const STATUS_TTL_MISSING_MS = 30 * 1000;
const SETUP_URL = browser.runtime.getURL('setup.html');
const CONTAINER_QUERY = 'phone-passkeys:container';
const MAX_FRAME_DEPTH = 16;

let active = null;   // request currently being served
let current = null;  // most recent request (kept so the dialog can show a final error)
let setupShownThisSession = false;
let statusCache = null; // { at, ok, promise }
// Request ports whose page went away or cancelled while the frame policy was
// being checked (before the request became active).
const closedPorts = new WeakSet();

function log(...args) {
  console.log('[phone-passkeys]', ...args);
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch (e) {
    return null;
  }
}

// Registrations for roaming authenticators that do not mention phones are
// nearly always "add a security key": the dialog leads with the key.
function prefersKey(cmd, publicKey) {
  const selection = publicKey.authenticatorSelection;
  if (cmd !== 'create' || !selection || selection.authenticatorAttachment !== 'cross-platform') return false;
  const hints = Array.isArray(publicKey.hints) ? publicKey.hints : [];
  return !hints.includes('hybrid') && !hints.includes('client-device');
}

function errorReply(name, message) {
  return { error: { name, message } };
}

browser.runtime.onConnect.addListener((port) => {
  if (port.name === REQUEST_PORT) onRequestPort(port);
  else if (port.name === DIALOG_PORT) onDialogPort(port);
});

// --------------------------------------------------------- setup & status

browser.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'install') openSetup(true);
});

// Spawns the host once to see whether it is installed and Bluetooth works.
async function probeHost() {
  try {
    const reply = await browser.runtime.sendNativeMessage(HOST_NAME, { type: 'ping' });
    return {
      installed: true,
      version: reply && reply.version ? String(reply.version) : null,
      bluetooth: !!(reply && reply.bluetooth),
    };
  } catch (e) {
    return { installed: false, error: e && e.message ? e.message : String(e) };
  }
}

// Cached host status. Pages ask for it on every isUserVerifyingPlatform-
// AuthenticatorAvailable() call, which must not spawn a process each time.
function hostStatus(fresh) {
  const now = Date.now();
  if (!fresh && statusCache) {
    const ttl = statusCache.ok ? STATUS_TTL_OK_MS : STATUS_TTL_MISSING_MS;
    if (now - statusCache.at < ttl) return statusCache.promise;
  }
  const entry = { at: now, ok: false, promise: null };
  entry.promise = probeHost().then((s) => {
    entry.ok = !!(s.installed && s.bluetooth);
    return s;
  });
  statusCache = entry;
  return entry.promise;
}

function forgetHostStatus() {
  statusCache = null;
}

// Warm the cache so the first page that asks gets an answer at once.
hostStatus(false).catch(() => {});

// Opens the setup page: always when asked to (force), otherwise at most once
// per browser session (when a request finds the host missing).
async function openSetup(force) {
  if (!force) {
    if (setupShownThisSession) return;
  }
  setupShownThisSession = true;
  try {
    await browser.tabs.create({ url: SETUP_URL });
  } catch (e) {
    log('could not open the setup page', e);
  }
}

browser.runtime.onMessage.addListener((msg) => {
  if (!msg || typeof msg !== 'object') return undefined;
  if (msg.type === 'hostStatus') return hostStatus(msg.fresh === true);
  if (msg.type === 'openSetup') return openSetup(true).then(() => true);
  return undefined;
});

// ------------------------------------------------------------ page requests

function onRequestPort(port) {
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'start') {
      startRequest(port, msg);
    } else if (msg.type === 'cancel') {
      if (active && active.requestPort === port) finish(active, errorReply('AbortError', 'The operation was aborted.'));
      else closedPorts.add(port);
    }
  });
  port.onDisconnect.addListener(() => {
    closedPorts.add(port);
    if (active && active.requestPort === port) finish(active, null);
  });
}

// Origins the host can serve (libwebauthn accepts https and http://localhost).
function isSupportedOrigin(origin) {
  return !!origin && (origin.startsWith('https://') || /^http:\/\/localhost(:\d+)?$/.test(origin));
}

// Permissions Policy of a nested frame (see policy.js). Walks up from the
// requesting frame, asking the tab's content scripts which frame element holds
// each frame; only extension code takes part, so a page cannot forge the
// answer. Unanswerable steps deny, which leaves the request to the browser.
async function framePolicy(tabId, frameId, origin, cmd) {
  const deny = { enabled: false, sameOriginWithAncestors: false };
  if (tabId == null) return deny;
  const links = [];
  let fid = frameId;
  let childOrigin = origin;
  while (fid !== 0) {
    if (links.length >= MAX_FRAME_DEPTH) return deny;
    let info;
    try {
      info = await browser.tabs.sendMessage(tabId, { type: CONTAINER_QUERY, frameId: fid });
    } catch (e) {
      return deny;
    }
    if (!info || typeof info !== 'object' || typeof info.frameId !== 'number' || info.frameId === fid) return deny;
    const parentOrigin = typeof info.origin === 'string' ? info.origin : null;
    links.push({
      childOrigin,
      parentOrigin,
      allowAttr: typeof info.allow === 'string' ? info.allow : null,
      srcOrigin: typeof info.srcOrigin === 'string' ? info.srcOrigin : null,
    });
    childOrigin = parentOrigin;
    fid = info.frameId;
  }
  return PhonePasskeysPolicy.evaluateChain(PhonePasskeysPolicy.FEATURES[cmd], links);
}

async function startRequest(port, msg) {
  const sender = port.sender || {};
  const origin = originOf(sender.url);
  if (!isSupportedOrigin(origin)) {
    // e.g. http://127.0.0.1: let the browser decide, as it would without us.
    port.postMessage({ useNative: true });
    return;
  }
  const cmd = msg.cmd === 'create' ? 'create' : 'get';
  const topOrigin = sender.tab && sender.tab.url ? originOf(sender.tab.url) : origin;
  let crossOrigin = false;
  if ((sender.frameId || 0) > 0) {
    const policy = await framePolicy(sender.tab && sender.tab.id, sender.frameId, origin, cmd);
    if (closedPorts.has(port)) return;
    if (!policy.enabled) {
      // The embedder did not allow WebAuthn here; the browser will refuse it.
      port.postMessage({ useNative: true });
      return;
    }
    // Cross-origin unless same-origin with every ancestor (A inside B inside A
    // is cross-origin although the top origin matches).
    crossOrigin = !policy.sameOriginWithAncestors || topOrigin !== origin;
  }

  if (active) {
    port.postMessage(errorReply('NotAllowedError', 'Another passkey request is already in progress.'));
    return;
  }

  const publicKey = msg.publicKey && typeof msg.publicKey === 'object' ? msg.publicKey : {};
  const rpId = publicKey.rpId || (publicKey.rp && publicKey.rp.id) || new URL(origin).hostname;

  const req = {
    id: String(msg.requestId),
    cmd,
    origin,
    topOrigin: crossOrigin ? topOrigin : null,
    rpId,
    requestPort: port,
    tabWindowId: sender.tab ? sender.tab.windowId : null,
    nativePort: null,
    dialogWindowId: null,
    dialogRequested: false,
    dialogClosed: false,
    dialogPort: null,
    watchdog: null,
    state: 'starting',
    detail: null,
    qrSvg: null,
    key: null, // last security key status from the host
    keyFirst: prefersKey(cmd, publicKey),
    onHostEnded: null,
    done: false,
    lingering: false,
    hostResponded: false,
  };
  active = req;
  current = req;
  log(`start ${req.cmd} for ${rpId} (${origin}${crossOrigin ? ' in ' + topOrigin : ''})`);
  req.watchdog = setTimeout(() => {
    finish(req, errorReply('NotAllowedError', 'The operation timed out.'), {
      linger: true,
      detail: 'The native host stopped responding.',
    });
  }, REQUEST_WATCHDOG_MS);

  let native;
  try {
    native = browser.runtime.connectNative(HOST_NAME);
  } catch (e) {
    finish(req, errorReply('NotAllowedError', `Phone Passkeys native host could not be started: ${e.message}`), {
      linger: true,
      detail: `The native host could not be started (${e.message}). Run install.sh and restart the browser.`,
    });
    return;
  }
  req.nativePort = native;
  native.onMessage.addListener((m) => onNativeMessage(req, m));
  native.onDisconnect.addListener((p) => {
    if (req.onHostEnded) req.onHostEnded();
    if (req.done) return;
    const err = p.error || browser.runtime.lastError;
    const message = err && err.message ? err.message : 'the native host exited unexpectedly';
    if (!req.hostResponded) {
      // The host is not installed or cannot start. Hand the request back to the
      // browser so built-in authenticators keep working, and show the setup page.
      log(`native host unavailable (${message}); falling back to the browser`);
      forgetHostStatus();
      finish(req, { useNative: true });
      openSetup(false);
      return;
    }
    finish(req, errorReply('NotAllowedError', `Phone Passkeys: ${message}`), {
      linger: true,
      detail: `Native host error: ${message}. Run install.sh to (re)install the host, then restart the browser.`,
    });
  });
  native.postMessage({
    type: 'start',
    id: req.id,
    cmd: req.cmd,
    origin,
    topOrigin: req.topOrigin || undefined,
    crossOrigin: crossOrigin || undefined,
    options: publicKey,
  });

  setTimeout(() => { if (!req.done) ensureDialog(req); }, DIALOG_DELAY_MS);
}

function onNativeMessage(req, m) {
  if (!m || typeof m !== 'object') return;
  if (req.onHostEnded && (m.type === 'error' || m.type === 'result')) req.onHostEnded();
  if (req.done) return;
  req.hostResponded = true;
  ensureDialog(req);
  switch (m.type) {
    case 'qr':
      req.qrSvg = m.svg;
      setDialogState(req, 'waiting', null);
      break;
    case 'state':
      setDialogState(req, m.state, m.detail || null);
      break;
    case 'key':
      req.key = {
        state: m.state,
        name: m.name || null,
        detail: m.detail || null,
        prompt: m.prompt,
        attempts: typeof m.attempts === 'number' ? m.attempts : null,
        accounts: Array.isArray(m.accounts) ? m.accounts : [],
        retry: m.retry === true,
      };
      updateDialog(req);
      break;
    case 'result':
      finish(req, { credential: m.credential }, { completed: true });
      break;
    case 'error':
      finish(req, errorReply(m.name || 'NotAllowedError', m.message || 'The operation failed.'), {
        linger: m.name !== 'AbortError',
        detail: m.message,
      });
      break;
    case 'log':
      log('host:', m.message);
      break;
    default:
      break;
  }
}

function finish(req, reply, opts = {}) {
  if (req.done) return;
  req.done = true;
  if (active === req) active = null;
  clearTimeout(req.watchdog);

  if (reply) {
    try { req.requestPort.postMessage(reply); } catch (e) { /* page went away */ }
  }

  const native = req.nativePort;
  if (native) {
    if (!opts.completed) {
      try { native.postMessage({ type: 'cancel', id: req.id }); } catch (e) { /* already gone */ }
    }
    // Give the host a moment to tell the phone the session ended cleanly.
    setTimeout(() => { try { native.disconnect(); } catch (e) { /* ignore */ } }, NATIVE_DISCONNECT_GRACE_MS);
  }

  if (opts.linger) {
    req.lingering = true;
    ensureDialog(req);
    setDialogState(req, 'error', opts.detail || (reply && reply.error && reply.error.message) || 'Something went wrong.');
    setTimeout(() => closeDialog(req), ERROR_LINGER_MS);
  } else {
    closeDialog(req);
  }

  if (req.tabWindowId != null) {
    browser.windows.update(req.tabWindowId, { focused: true }).catch(() => {});
  }
}

// Hands the request to the browser's own prompt. Firefox refuses WebAuthn while
// another window (our dialog) has the focus, and two programs cannot drive one
// key, so the dialog has to be gone and the host done before the page is told.
async function handToBrowser(req) {
  const hostEnded = new Promise((resolve) => {
    req.onHostEnded = resolve;
    setTimeout(resolve, HANDOFF_GRACE_MS);
  });
  finish(req, null);
  await hostEnded;
  if (req.tabWindowId != null) {
    await browser.windows.update(req.tabWindowId, { focused: true }).catch(() => {});
  }
  try { req.requestPort.postMessage({ useNative: true, afterDialog: true }); } catch (e) { /* page went away */ }
}

// ------------------------------------------------------------------ dialog

function snapshot(req) {
  return {
    type: 'update',
    cmd: req.cmd,
    rpId: req.rpId,
    origin: req.origin,
    state: req.state,
    detail: req.detail,
    qrSvg: req.qrSvg,
    key: req.key,
    keyFirst: req.keyFirst,
  };
}

function setDialogState(req, state, detail) {
  req.state = state;
  req.detail = detail;
  updateDialog(req);
}

function updateDialog(req) {
  if (req.dialogPort) {
    try { req.dialogPort.postMessage(snapshot(req)); } catch (e) { /* dialog closed */ }
  }
}

function ensureDialog(req) {
  if (req.dialogRequested || req.dialogClosed || (req.done && !req.lingering)) return;
  req.dialogRequested = true;
  browser.windows.create({
    url: browser.runtime.getURL('dialog.html'),
    type: 'popup',
    width: DIALOG_WIDTH,
    height: DIALOG_HEIGHT,
  }).then((win) => {
    req.dialogWindowId = win.id;
    // The request may have ended while the window was being created.
    if (req.dialogClosed || (req.done && !req.lingering)) closeDialog(req);
  }, (e) => log('could not open the dialog window', e));
}

function closeDialog(req) {
  req.dialogClosed = true;
  const id = req.dialogWindowId;
  req.dialogWindowId = null;
  if (id != null) browser.windows.remove(id).catch(() => {});
}

function onDialogPort(port) {
  const req = current;
  if (!req) {
    try { port.postMessage({ type: 'close' }); } catch (e) { /* ignore */ }
    return;
  }
  req.dialogPort = port;
  port.postMessage(snapshot(req));

  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'cancel') {
      if (!req.done) finish(req, errorReply('NotAllowedError', 'The operation either timed out or was not allowed.'));
      else closeDialog(req);
    } else if (msg.type === 'useSecurityKey') {
      if (!req.done) handToBrowser(req);
    } else if (msg.type === 'answer') {
      // A PIN or account choice for the key; never stored or logged.
      if (req.done || !req.key || req.key.prompt !== msg.prompt) return;
      req.key = { state: 'busy', name: req.key.name };
      try {
        req.nativePort.postMessage({ type: 'answer', id: req.id, prompt: msg.prompt, value: msg.value });
      } catch (e) { /* host went away */ }
      updateDialog(req);
    } else if (msg.type === 'close') {
      closeDialog(req);
    }
  });

  port.onDisconnect.addListener(() => {
    if (req.dialogPort === port) req.dialogPort = null;
    req.dialogWindowId = null;
    if (!req.done) finish(req, errorReply('NotAllowedError', 'The operation either timed out or was not allowed.'));
  });
}
