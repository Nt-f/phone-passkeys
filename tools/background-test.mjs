#!/usr/bin/env node
// Unit test for extension/background.js: runs it against a mocked `browser`
// API and a manual clock, and checks the request state machine (origin
// handling, fallback when the host is missing, the setup tab, the dialog
// window, the watchdog and the host status cache).
// Usage: node tools/background-test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const policySource = readFileSync(path.join(here, '..', 'extension', 'policy.js'), 'utf8');
const source = readFileSync(path.join(here, '..', 'extension', 'background.js'), 'utf8');

const flush = () => new Promise((r) => setImmediate(r));
// Objects built inside the VM have its own Object.prototype; compare as JSON.
const plain = (x) => JSON.parse(JSON.stringify(x));

function event() {
  const fns = [];
  return {
    addListener: (fn) => fns.push(fn),
    fire: (...args) => fns.map((fn) => fn(...args)),
  };
}

// A fresh background page with its own mocks and clock.
// `frames` maps a frame id to what the content script of its parent reports
// about it: { parent, origin (of the parent), allow, srcOrigin }.
function boot({ hostInstalled = true, frames = {} } = {}) {
  let now = 0;
  let timerId = 0;
  const timers = new Map();
  const clock = {
    setTimeout: (fn, ms) => { timers.set(++timerId, { at: now + (ms || 0), fn }); return timerId; },
    clearTimeout: (id) => { timers.delete(id); },
    async advance(ms) {
      await flush(); // deliver pending events (e.g. a failed host spawn) first
      const end = now + ms;
      for (;;) {
        const due = [...timers.entries()].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!due) break;
        timers.delete(due[0]);
        now = due[1].at;
        due[1].fn();
        await flush();
      }
      now = end;
      await flush();
    },
  };

  const state = { natives: [], windows: [], removedWindows: [], tabs: [], pings: 0 };
  const onConnect = event();
  const onMessage = event();

  const browser = {
    runtime: {
      getURL: (p) => `moz-extension://test/${p}`,
      onConnect,
      onMessage,
      onInstalled: event(),
      lastError: null,
      sendNativeMessage: async () => {
        state.pings++;
        if (!hostInstalled) throw new Error('No such native application phone_passkeys_host');
        return { type: 'pong', version: '9.9.9', bluetooth: true };
      },
      connectNative: () => {
        const port = {
          sent: [],
          onMessage: event(),
          onDisconnect: event(),
          postMessage: (m) => port.sent.push(m),
          disconnect: () => { port.disconnected = true; },
        };
        state.natives.push(port);
        if (!hostInstalled) {
          queueMicrotask(() => port.onDisconnect.fire({ error: { message: 'No such native application' } }));
        }
        return port;
      },
    },
    tabs: {
      create: async (o) => { state.tabs.push(o.url); return {}; },
      sendMessage: async (tabId, msg) => {
        assert.equal(msg.type, 'phone-passkeys:container');
        const f = frames[msg.frameId];
        if (!f) throw new Error('Could not establish connection. Receiving end does not exist.');
        return { frameId: f.parent, origin: f.origin, allow: f.allow ?? null, srcOrigin: f.srcOrigin ?? null };
      },
    },
    windows: {
      create: async (o) => { const w = { id: 100 + state.windows.length, ...o }; state.windows.push(w); return w; },
      remove: async (id) => { state.removedWindows.push(id); },
      update: async () => {},
    },
  };

  const context = vm.createContext({
    browser, console: { log() {} }, URL, Promise, queueMicrotask,
    setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout,
  });
  vm.runInContext(policySource, context);
  vm.runInContext(source, context);

  // Connects a content-script port as the given frame and starts a request.
  function request({ url = 'https://webauthn.io/login', tabUrl = url, frameId = 0, cmd = 'get', publicKey = { challenge: 'AQ', rpId: 'webauthn.io' }, extra = {} } = {}) {
    const port = {
      name: 'phone-passkeys-request',
      sender: { url, frameId, tab: { id: 5, url: tabUrl, windowId: 1 } },
      replies: [],
      onMessage: event(),
      onDisconnect: event(),
      postMessage: (m) => port.replies.push(m),
    };
    onConnect.fire(port);
    port.onMessage.fire({ type: 'start', requestId: `r${Math.random()}`, cmd, publicKey, ...extra });
    return port;
  }

  function dialog() {
    const port = {
      name: 'phone-passkeys-dialog', updates: [], onMessage: event(), onDisconnect: event(),
      postMessage: (m) => port.updates.push(m),
    };
    onConnect.fire(port);
    return port;
  }

  return { state, clock, request, dialog, onMessage, flush };
}

let passed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log(`ok   ${name}`); }
  catch (e) { console.log(`FAIL ${name}\n     ${e.stack}`); process.exitCode = 1; }
}

await test('the origin comes from the sender, not from page data', async () => {
  const { state, request } = boot();
  request({ url: 'https://webauthn.io/x', extra: { origin: 'https://bank.example' } });
  const start = state.natives[0].sent[0];
  assert.equal(start.type, 'start');
  assert.equal(start.origin, 'https://webauthn.io');
  assert.equal(start.topOrigin, undefined);
  assert.equal(start.crossOrigin, undefined);
});

await test('origins the host cannot serve go to the browser', async () => {
  const { state, request } = boot();
  const port = request({ url: 'http://127.0.0.1:8080/' });
  assert.deepEqual(plain(port.replies), [{ useNative: true }]);
  assert.equal(state.natives.length, 0);
});

await test('an allowed cross-origin iframe runs with its top origin', async () => {
  const { state, request } = boot({
    frames: { 3: { parent: 0, origin: 'https://shop.example', allow: 'publickey-credentials-get', srcOrigin: 'https://idp.example' } },
  });
  request({ url: 'https://idp.example/frame', tabUrl: 'https://shop.example/', frameId: 3 });
  await flush();
  const start = state.natives[0].sent[0];
  assert.equal(start.topOrigin, 'https://shop.example');
  assert.equal(start.crossOrigin, true);
});

await test('a cross-origin iframe without allow= is left to the browser', async () => {
  const { state, request } = boot({ frames: { 3: { parent: 0, origin: 'https://shop.example' } } });
  const port = request({ url: 'https://ads.example/frame', tabUrl: 'https://shop.example/', frameId: 3 });
  await flush();
  assert.deepEqual(plain(port.replies), [{ useNative: true }]);
  assert.equal(state.natives.length, 0);
});

await test('create needs its own feature', async () => {
  const { state, request } = boot({
    frames: { 3: { parent: 0, origin: 'https://shop.example', allow: 'publickey-credentials-get *' } },
  });
  const port = request({ url: 'https://idp.example/frame', tabUrl: 'https://shop.example/', frameId: 3, cmd: 'create' });
  await flush();
  assert.deepEqual(plain(port.replies), [{ useNative: true }]);
  assert.equal(state.natives.length, 0);
});

await test('a disallowed frame cannot grant the feature to a frame it embeds', async () => {
  // shop.example > ads.example (no allow) > ads.example (allow="... *")
  const { state, request } = boot({
    frames: {
      4: { parent: 3, origin: 'https://ads.example', allow: 'publickey-credentials-get *' },
      3: { parent: 0, origin: 'https://shop.example' },
    },
  });
  const port = request({ url: 'https://ads.example/inner', tabUrl: 'https://shop.example/', frameId: 4 });
  await flush();
  assert.deepEqual(plain(port.replies), [{ useNative: true }]);
  assert.equal(state.natives.length, 0);
});

await test('A inside B inside A is cross-origin', async () => {
  const { state, request } = boot({
    frames: {
      7: { parent: 6, origin: 'https://b.example', allow: 'publickey-credentials-get *' },
      6: { parent: 0, origin: 'https://a.example', allow: 'publickey-credentials-get *' },
    },
  });
  request({ url: 'https://a.example/inner', tabUrl: 'https://a.example/', frameId: 7 });
  await flush();
  const start = state.natives[0].sent[0];
  assert.equal(start.crossOrigin, true);
  assert.equal(start.topOrigin, 'https://a.example');
});

await test('same-origin frames need no allow attribute', async () => {
  const { state, request } = boot({ frames: { 2: { parent: 0, origin: 'https://webauthn.io' } } });
  request({ url: 'https://webauthn.io/frame', frameId: 2 });
  await flush();
  const start = state.natives[0].sent[0];
  assert.equal(start.crossOrigin, undefined);
  assert.equal(start.topOrigin, undefined);
});

await test('frames whose parent does not answer are left to the browser', async () => {
  const { state, request } = boot();
  const port = request({ url: 'https://webauthn.io/frame', frameId: 9 });
  await flush();
  assert.deepEqual(plain(port.replies), [{ useNative: true }]);
  assert.equal(state.natives.length, 0);
});

await test('a page that goes away during the policy check starts nothing', async () => {
  const { state, request } = boot({ frames: { 2: { parent: 0, origin: 'https://webauthn.io' } } });
  const port = request({ url: 'https://webauthn.io/frame', frameId: 2 });
  port.onDisconnect.fire();
  await flush();
  assert.equal(state.natives.length, 0);
});

await test('missing host: hand back to the browser, no dialog, setup tab once per session', async () => {
  const { state, clock, request } = boot({ hostInstalled: false });
  const first = request();
  await clock.advance(1000);
  assert.deepEqual(plain(first.replies), [{ useNative: true }]);
  assert.equal(state.windows.length, 0, 'no dialog window flashes open');
  assert.equal(state.tabs.length, 1);
  await clock.advance(10 * 60 * 1000);
  const second = request();
  await clock.advance(1000);
  assert.deepEqual(plain(second.replies), [{ useNative: true }]);
  assert.equal(state.tabs.length, 1, 'the setup tab is not reopened');
});

await test('successful ceremony: dialog opens, credential is relayed, dialog closes', async () => {
  const { state, clock, request } = boot();
  const port = request();
  const native = state.natives[0];
  native.onMessage.fire({ type: 'qr', svg: '<svg/>' });
  await flush();
  assert.equal(state.windows.length, 1);
  native.onMessage.fire({ type: 'result', credential: { id: 'abc' } });
  await clock.advance(2000);
  assert.deepEqual(plain(port.replies), [{ credential: { id: 'abc' } }]);
  assert.deepEqual(state.removedWindows, [state.windows[0].id]);
  assert.ok(!native.sent.some((m) => m.type === 'cancel'), 'a completed request is not cancelled');
  assert.equal(native.disconnected, true);
});

await test('the browser prompt is used only once the dialog and the host are out of the way', async () => {
  const { state, clock, request, dialog } = boot();
  const port = request();
  const native = state.natives[0];
  native.onMessage.fire({ type: 'qr', svg: '<svg/>' });
  await flush();
  dialog().onMessage.fire({ type: 'useSecurityKey' });
  await flush();
  assert.deepEqual(state.removedWindows, [state.windows[0].id]);
  assert.ok(native.sent.some((m) => m.type === 'cancel'));
  assert.equal(port.replies.length, 0, 'the host still holds the key');
  native.onMessage.fire({ type: 'error', name: 'AbortError' });
  await flush();
  assert.deepEqual(plain(port.replies), [{ useNative: true, afterDialog: true }]);

  // A host that never confirms does not block the handoff.
  const second = request();
  state.natives[1].onMessage.fire({ type: 'qr', svg: '<svg/>' });
  await flush();
  dialog().onMessage.fire({ type: 'useSecurityKey' });
  await clock.advance(1300);
  assert.deepEqual(plain(second.replies), [{ useNative: true, afterDialog: true }]);
});

await test('security key prompts reach the dialog and answers reach the host once', async () => {
  const { state, request, dialog } = boot();
  request();
  const native = state.natives[0];
  native.onMessage.fire({ type: 'key', state: 'pin', name: 'Key', prompt: 4, attempts: 8 });
  await flush();
  const d = dialog();
  assert.equal(d.updates.at(-1).key.state, 'pin');
  d.onMessage.fire({ type: 'answer', prompt: 3, value: 'old' });
  d.onMessage.fire({ type: 'answer', prompt: 4, value: '1234' });
  d.onMessage.fire({ type: 'answer', prompt: 4, value: '1234' });
  const answers = native.sent.filter((m) => m.type === 'answer');
  assert.equal(answers.length, 1);
  assert.equal(answers[0].value, '1234');
  assert.equal(d.updates.at(-1).key.state, 'busy');
  assert.ok(!JSON.stringify(d.updates).includes('1234'));
});

await test('registrations for roaming authenticators lead with the key unless phones are hinted', async () => {
  for (const [hints, expected] of [[undefined, true], [['hybrid'], false]]) {
    const { state, request, dialog } = boot();
    request({ cmd: 'create', publicKey: { hints, authenticatorSelection: { authenticatorAttachment: 'cross-platform' } } });
    state.natives[0].onMessage.fire({ type: 'qr', svg: '<svg/>' });
    assert.equal(dialog().updates[0].keyFirst, expected);
  }
});

await test('a second concurrent request is rejected', async () => {
  const { request } = boot();
  request();
  const second = request();
  assert.equal(second.replies[0].error.name, 'NotAllowedError');
});

await test('the watchdog ends a request whose host never answers', async () => {
  const { state, clock, request } = boot();
  const port = request();
  await clock.advance(10 * 60 * 1000);
  assert.equal(port.replies.length, 0);
  await clock.advance(61 * 1000);
  assert.equal(port.replies[0].error.name, 'NotAllowedError');
  assert.ok(state.natives[0].sent.some((m) => m.type === 'cancel'));
  // The next request is accepted again.
  const next = request();
  assert.equal(next.replies.length, 0);
});

await test('host status is cached, and refreshed on request', async () => {
  const { state, onMessage } = boot();
  const ask = (msg) => onMessage.fire(msg)[0];
  assert.equal(state.pings, 1, 'the cache is warmed at startup');
  assert.equal((await ask({ type: 'hostStatus' })).installed, true);
  await ask({ type: 'hostStatus' });
  assert.equal(state.pings, 1);
  await ask({ type: 'hostStatus', fresh: true });
  assert.equal(state.pings, 2);
});

console.log(`\n${passed} test(s) passed${process.exitCode ? ', some FAILED' : ''}`);
