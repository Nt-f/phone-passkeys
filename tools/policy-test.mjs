#!/usr/bin/env node
// Unit test for extension/policy.js: the iframe `allow` attribute parser and
// the inherited-policy rule for publickey-credentials-get/create.
// Usage: node tools/policy-test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const source = readFileSync(path.join(here, '..', 'extension', 'policy.js'), 'utf8');
const context = vm.createContext({ URL });
vm.runInContext(`${source}\nthis.policy = PhonePasskeysPolicy;`, context);
const { childEnabled, allowlistFor, FEATURES } = context.policy;

const GET = FEATURES.get;
const CREATE = FEATURES.create;
const parent = 'https://shop.example';
const idp = 'https://idp.example';
const check = (allowAttr, childOrigin, extra = {}) => childEnabled({
  feature: GET, parentEnabled: true, parentOrigin: parent, childOrigin,
  allowAttr, srcOrigin: idp, ...extra,
});

let passed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log(`ok   ${name}`); }
  catch (e) { console.log(`FAIL ${name}\n     ${e.stack}`); process.exitCode = 1; }
}

test('allow attribute parsing', () => {
  assert.equal(allowlistFor(null, GET), null);
  assert.equal(allowlistFor('camera; microphone', GET), null);
  assert.deepEqual([...allowlistFor('camera *; publickey-credentials-get', GET)], []);
  assert.deepEqual([...allowlistFor('PublicKey-Credentials-Get  https://a.example  \'self\' ', GET)], ['https://a.example', "'self'"]);
  assert.equal(allowlistFor('publickey-credentials-get *', CREATE), null);
});

test('default allowlist is self: same-origin frames only', () => {
  assert.equal(check(null, parent), true);
  assert.equal(check(null, idp), false);
  assert.equal(check('camera *', idp), false);
});

test('a bare feature name means the frame\'s src origin', () => {
  assert.equal(check('publickey-credentials-get', idp), true);
  // The frame navigated somewhere else than its src.
  assert.equal(check('publickey-credentials-get', 'https://evil.example'), false);
});

test('explicit allowlists', () => {
  assert.equal(check('publickey-credentials-get *', 'https://any.example'), true);
  assert.equal(check('publickey-credentials-get https://idp.example', idp), true);
  assert.equal(check('publickey-credentials-get https://idp.example', 'https://other.example'), false);
  assert.equal(check("publickey-credentials-get 'self'", idp), false);
  assert.equal(check("publickey-credentials-get 'self'", parent), true);
  assert.equal(check("publickey-credentials-get 'none'", parent), false);
  assert.equal(check('publickey-credentials-get https://*.example.org', 'https://login.example.org'), true);
  assert.equal(check('publickey-credentials-get https://*.example.org', 'https://example.org'), false);
});

test('a disabled parent disables its children', () => {
  assert.equal(check('publickey-credentials-get *', idp, { parentEnabled: false }), false);
});

test('opaque child origins are never allowed', () => {
  assert.equal(check('publickey-credentials-get *', null), false);
});

test('get and create are separate features', () => {
  assert.equal(check('publickey-credentials-get *', idp, { feature: CREATE }), false);
  assert.equal(check('publickey-credentials-create *', idp, { feature: CREATE }), true);
});

test('chains: evaluated from the top down, with the ancestor origins', () => {
  const { evaluateChain } = context.policy;
  // Requesting frame first. shop > idp (allowed) : enabled, cross-origin.
  let r = evaluateChain(GET, [{ childOrigin: idp, parentOrigin: parent, allowAttr: 'publickey-credentials-get', srcOrigin: idp }]);
  assert.equal(r.enabled, true);
  assert.equal(r.sameOriginWithAncestors, false);
  // shop > ads (not allowed) > ads (allow *): the middle frame cannot grant it.
  r = evaluateChain(GET, [
    { childOrigin: 'https://ads.example', parentOrigin: 'https://ads.example', allowAttr: 'publickey-credentials-get *', srcOrigin: null },
    { childOrigin: 'https://ads.example', parentOrigin: parent, allowAttr: null, srcOrigin: null },
  ]);
  assert.equal(r.enabled, false);
  // Same origin all the way up.
  r = evaluateChain(GET, [{ childOrigin: parent, parentOrigin: parent, allowAttr: null, srcOrigin: null }]);
  assert.deepEqual({ ...r }, { enabled: true, sameOriginWithAncestors: true });
});

console.log(`\n${passed} test(s) passed${process.exitCode ? ', some FAILED' : ''}`);
