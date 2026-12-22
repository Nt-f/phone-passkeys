// Phone Passkeys - dialog window script. Pure view: the background script owns
// all state and closes this window when the request is over.
'use strict';

const STATUS = {
  starting: 'Preparing a QR code…',
  waiting: 'Waiting for you to scan the code…',
  connecting: 'Phone found. Connecting…',
  connected: 'Connected. Follow the prompts on your phone.',
  nophone: 'Bluetooth is off, so a phone cannot be used.',
  restarting: 'The connection failed. Showing a new code…',
  error: 'Something went wrong.',
};

const $ = (id) => document.getElementById(id);
let lastSvg = null;
let phoneShown = false; // the user asked for the phone on a key-first request
let shownPrompt = null; // question on screen; redrawn only when it changes
let last = null;

const port = browser.runtime.connect({ name: 'phone-passkeys-dialog' });
port.onMessage.addListener((msg) => {
  if (!msg || typeof msg !== 'object') return;
  if (msg.type === 'close') { window.close(); return; }
  if (msg.type === 'update') render(msg);
});
port.onDisconnect.addListener(() => window.close());

function keyStatus(k) {
  const name = k.name || 'your security key';
  switch (k.state) {
    case 'touch':
      if (!k.retry) return `Touch ${name}.`;
      return 'Fingerprint not recognised. Try again.';
    case 'busy': return 'Checking…';
    case 'pin':
      if (k.attempts !== null && k.attempts < 8) {
        return `Enter the PIN of ${name}. ${k.attempts} ${k.attempts === 1 ? 'try' : 'tries'} left.`;
      }
      return `Enter the PIN of ${name}.`;
    case 'choose': return 'Choose an account.';
    case 'problem': return k.detail || 'This security key cannot be used.';
    default: return '';
  }
}

// `k` is null when the host does not drive keys for this request (a phone-only
// request, or an older host): then only the browser's own prompt is offered.
function renderKey(k, failed) {
  const status = $('key-status');
  const text = k && !failed ? keyStatus(k) : '';
  status.textContent = text;
  status.hidden = !text;
  status.classList.toggle('error', !!k && (k.state === 'problem' || k.retry === true));
  $('use-key').textContent = k ? 'Use the browser’s prompt' : 'Use security key';

  const prompt = k && !failed && (k.state === 'pin' || k.state === 'choose') ? k.prompt : null;
  if (prompt === shownPrompt) return;
  shownPrompt = prompt;
  $('pin').value = '';
  $('pin-form').hidden = prompt === null || k.state !== 'pin';
  const accounts = $('accounts');
  accounts.hidden = prompt === null || k.state !== 'choose';
  accounts.replaceChildren();
  if (!$('pin-form').hidden) $('pin').focus();
  if (!accounts.hidden) {
    k.accounts.forEach((label, index) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = label;
      button.addEventListener('click', () => answer(index));
      accounts.append(button);
    });
  }
}

function answer(value) {
  if (shownPrompt !== null) port.postMessage({ type: 'answer', prompt: shownPrompt, value });
}

function render(s) {
  last = s;
  for (const el of document.querySelectorAll('.rp')) el.textContent = s.rpId || '';
  const creating = s.cmd === 'create';
  $('heading').textContent = creating ? 'Create a passkey' : 'Use a passkey';
  document.title = `${creating ? 'Create a passkey' : 'Sign in'} · ${s.rpId || ''}`;

  if (s.qrSvg && s.qrSvg !== lastSvg) {
    lastSvg = s.qrSvg;
    $('qr-img').src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(s.qrSvg);
    $('qr-img').hidden = false;
    $('qr-badge').hidden = false;
    $('qr-placeholder').hidden = true;
  }

  $('qr').classList.toggle('scanned', s.state === 'connecting' || s.state === 'connected');

  const status = $('status');
  let text = STATUS[s.state] || s.state || '';
  if (s.state === 'error' && s.detail) text = s.detail;
  status.textContent = text;
  status.classList.toggle('error', s.state === 'error');

  const keyOnTop = s.keyFirst === true;
  document.body.classList.toggle('key-first', keyOnTop);
  $('phone').hidden = keyOnTop && !phoneShown && s.state !== 'error';
  $('show-phone').hidden = !keyOnTop || phoneShown || s.state === 'nophone' || s.state === 'error';
  $('qr').hidden = s.state === 'nophone' || (keyOnTop && !phoneShown);
  renderKey(s.key || null, s.state === 'error');

  if (s.state === 'error') {
    $('cancel').textContent = 'Close';
    $('use-key').disabled = true;
  }
}

$('cancel').addEventListener('click', () => port.postMessage({ type: 'cancel' }));
$('use-key').addEventListener('click', () => port.postMessage({ type: 'useSecurityKey' }));
$('show-phone').addEventListener('click', () => { phoneShown = true; render(last); });
$('pin-form').addEventListener('submit', (e) => {
  e.preventDefault();
  if ($('pin').value) answer($('pin').value);
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') port.postMessage({ type: 'cancel' });
});
