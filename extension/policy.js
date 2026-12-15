// Phone Passkeys - Permissions Policy rules for nested frames (background).
//
// A cross-origin iframe may only use WebAuthn when its embedder allows it
// (`<iframe allow="publickey-credentials-get">`, and `-create` for
// registration). The browser enforces this for its own implementation; since
// page.js replaces that implementation, the extension enforces it too.
//
// background.js walks from the requesting frame up to the top: for each frame
// it asks the content scripts of the tab (runtime messaging, which pages
// cannot see or forge) which frame contains it, and gets back that container's
// `allow` attribute and declared origin plus the embedding document's origin.
// This file holds the pure rule applied to each step (Permissions Policy,
// "define an inherited policy for feature in container").
//
// Limitation: a Permissions-Policy *response header* cannot be read by an
// extension, so only the iframe attribute and the default allowlist ('self')
// are applied.
'use strict';

// eslint-disable-next-line no-unused-vars
var PhonePasskeysPolicy = (() => {
  const FEATURES = {
    get: 'publickey-credentials-get',
    create: 'publickey-credentials-create',
  };

  function originOf(url, base) {
    try {
      const o = new URL(url, base).origin;
      return o && o !== 'null' ? o : null;
    } catch (e) {
      return null;
    }
  }

  // Returns the allowlist tokens declared for `feature` in an `allow`
  // attribute, or null when the attribute does not mention the feature.
  function allowlistFor(allowAttr, feature) {
    if (typeof allowAttr !== 'string') return null;
    for (const directive of allowAttr.split(';')) {
      const tokens = directive.trim().split(/\s+/).filter(Boolean);
      if (tokens.length && tokens[0].toLowerCase() === feature) return tokens.slice(1);
    }
    return null;
  }

  function matchesOriginToken(token, origin) {
    if (!origin) return false;
    const wildcard = /^([a-z][a-z0-9+.-]*):\/\/\*\.(.+)$/i.exec(token);
    if (wildcard) {
      const base = originOf(`${wildcard[1]}://${wildcard[2]}`);
      if (!base) return false;
      const u = new URL(origin);
      const b = new URL(base);
      return u.protocol === b.protocol && u.port === b.port && u.hostname.endsWith(`.${b.hostname}`);
    }
    return originOf(token) === origin;
  }

  // Inherited policy for a document at `childOrigin` loaded in a container
  // whose `allow` attribute is `allowAttr`, inside a document at
  // `parentOrigin` for which the feature is `parentEnabled`. `srcOrigin` is the
  // container's declared origin (what 'src' refers to). Opaque origins are null.
  function childEnabled({ feature, parentEnabled, parentOrigin, childOrigin, allowAttr, srcOrigin }) {
    if (!parentEnabled || !childOrigin) return false;
    const list = allowlistFor(allowAttr, feature);
    // Not declared: the default allowlist of both features is 'self'.
    if (list === null) return childOrigin === parentOrigin;
    const tokens = list.length ? list : ["'src'"];
    if (tokens.some((t) => t.toLowerCase() === "'none'")) return false;
    return tokens.some((t) => {
      const tok = t.toLowerCase();
      if (tok === '*') return true;
      if (tok === "'self'") return childOrigin === parentOrigin;
      if (tok === "'src'") return childOrigin === srcOrigin;
      return matchesOriginToken(t, childOrigin);
    });
  }

  // Evaluates a chain of containers, listed from the requesting frame upwards
  // (each link: { childOrigin, parentOrigin, allowAttr, srcOrigin }), for a
  // top-level document where the feature is enabled.
  function evaluateChain(feature, links) {
    let enabled = true;
    let sameOriginWithAncestors = true;
    for (let i = links.length - 1; i >= 0; i--) {
      const l = links[i];
      enabled = childEnabled({ feature, parentEnabled: enabled, ...l });
      if (!l.childOrigin || l.childOrigin !== l.parentOrigin) sameOriginWithAncestors = false;
    }
    return { enabled, sameOriginWithAncestors };
  }

  return { FEATURES, originOf, allowlistFor, childEnabled, evaluateChain };
})();
