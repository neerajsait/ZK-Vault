/**
 * Client-side crypto, UI controller, and template SRI tests.
 * Runs natively with Node 20+:
 *   node --test tests/test_crypto_and_ui.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

globalThis.window = { addEventListener: () => {} };
let cryptoSrc = fs.readFileSync(path.join(ROOT, 'static', 'vault-crypto.js'), 'utf8');
cryptoSrc = cryptoSrc.replace(
  "import { argon2id } from 'hash-wasm';",
  "const argon2id = async () => { throw new Error('argon2id WASM stub'); };"
);
const vaultCrypto = await import(
  'data:text/javascript;base64,' + Buffer.from(cryptoSrc).toString('base64')
);

const indexSrc = fs.readFileSync(path.join(ROOT, 'static', 'index.js'), 'utf8');

test('generateRecordId returns unique 11-char URL-safe IDs', () => {
  const re = /^[A-Za-z0-9_-]{8,12}$/;
  const ids = new Set();
  for (let i = 0; i < 100; i++) {
    const id = vaultCrypto.generateRecordId();
    assert.match(id, re);
    assert.equal(id.length, 11);
    ids.add(id);
  }
  assert.equal(ids.size, 100);
});

test('HKDF derivations separate login verifier, secret key, and secret verifier', async () => {
  const key1 = crypto.getRandomValues(new Uint8Array(32));
  const key2 = crypto.getRandomValues(new Uint8Array(32));
  const loginVerifier = await vaultCrypto.deriveLoginVerifier(key1);
  const secretKey = await vaultCrypto.deriveSecretVaultKey(key1, key2);
  const secretVerifier = await vaultCrypto.deriveSecretVerifier(key1, key2);

  assert.equal(Buffer.from(loginVerifier, 'base64').length, 32);
  assert.equal(secretKey.length, 32);
  assert.equal(Buffer.from(secretVerifier, 'base64').length, 32);
  assert.notEqual(loginVerifier, secretVerifier);
  assert.notEqual(Buffer.from(secretKey).toString('base64'), secretVerifier);
});

test('encryptRecord/decryptRecord v1 round-trip binds record ID, version byte, and file indices', async () => {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const idA = vaultCrypto.generateRecordId();
  const idB = vaultCrypto.generateRecordId();
  const record = {
    title: 'Bank',
    notes: 'Secret note',
    files: [
      { filename: 'a.txt', mime_type: 'text/plain', bytes: new TextEncoder().encode('file-zero') },
      { filename: 'b.txt', mime_type: 'text/plain', bytes: new TextEncoder().encode('file-one') },
    ],
  };

  const ct = await vaultCrypto.encryptRecord(key, record, idA);
  const raw = Buffer.from(ct, 'base64');
  assert.equal(raw[0], 0x01);

  const dec = await vaultCrypto.decryptRecord(key, ct, idA);
  assert.equal(dec.title, 'Bank');
  assert.equal(dec.notes, 'Secret note');
  assert.equal(dec.files.length, 2);
  assert.equal(new TextDecoder().decode(dec.files[0].decryptedBytes), 'file-zero');
  assert.equal(new TextDecoder().decode(dec.files[1].decryptedBytes), 'file-one');

  // Cross-record swap fails.
  await assert.rejects(() => vaultCrypto.decryptRecord(key, ct, idB));

  // Version byte tamper fails.
  const tampered = Buffer.from(raw);
  tampered[0] = 0x02;
  await assert.rejects(
    () => vaultCrypto.decryptRecord(key, tampered.toString('base64'), idA),
    /Unsupported ciphertext version: 2/
  );

  // Truncated ciphertext fails.
  await assert.rejects(
    () => vaultCrypto.decryptRecord(key, Buffer.from([1, 2, 3]).toString('base64'), idA),
    /too short/
  );

  // Embedded file version byte and index-swap attack fail.
  const innerObj = JSON.parse(await vaultCrypto.decryptString(key, ct, `record:${idA}`));
  assert.equal(Buffer.from(innerObj.files[0].data, 'base64')[0], 0x01);
  assert.equal(Buffer.from(innerObj.files[1].data, 'base64')[0], 0x01);
  [innerObj.files[0].data, innerObj.files[1].data] = [innerObj.files[1].data, innerObj.files[0].data];
  const swappedOuter = await vaultCrypto.encryptString(key, JSON.stringify(innerObj), `record:${idA}`);
  await assert.rejects(() => vaultCrypto.decryptRecord(key, swappedOuter, idA));

  // Missing recordId rejected.
  await assert.rejects(() => vaultCrypto.encryptRecord(key, record, ''), /recordId is required/);
  await assert.rejects(() => vaultCrypto.decryptRecord(key, ct), /recordId is required/);
});

test('encryptString/decryptString authenticate optional AAD label', async () => {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const ct = await vaultCrypto.encryptString(key, 'payload', 'ctx:1');
  assert.equal(await vaultCrypto.decryptString(key, ct, 'ctx:1'), 'payload');
  await assert.rejects(() => vaultCrypto.decryptString(key, ct, 'ctx:2'));
});

test('password, Base32 secret code validators, and clearVaultKeys zeroing', () => {
  assert.deepEqual(vaultCrypto.validateVaultPassword('StrongPass!12'), []);
  assert.ok(vaultCrypto.validateVaultPassword('weak').length > 0);
  assert.deepEqual(vaultCrypto.validateVaultPassword(''), ['Password is required.']);

  assert.deepEqual(vaultCrypto.validateSecretCode('ABCDEFGH2345'), []);
  assert.deepEqual(vaultCrypto.validateSecretCode('abcdefgh2345'), []);
  assert.ok(vaultCrypto.validateSecretCode('SHORT189').length > 0);

  const k1 = new Uint8Array([1, 2, 3, 4]);
  const k2 = new Uint8Array([5, 6, 7, 8]);
  vaultCrypto.setVaultKey1(k1);
  vaultCrypto.setSecretVaultKey(k2);
  vaultCrypto.clearVaultKeys();
  assert.deepEqual(Array.from(k1), [0, 0, 0, 0]);
  assert.deepEqual(Array.from(k2), [0, 0, 0, 0]);
  assert.equal(vaultCrypto.getVaultKey1(), null);
  assert.equal(vaultCrypto.getSecretVaultKey(), null);
});

test('setupSecretVault surfaces 400, 401, 403, 429, and non-JSON 200 properly', async () => {
  const start = indexSrc.indexOf('function setupSecretVault()');
  const end = indexSrc.indexOf('\nasync function loadSecretRecords()', start);
  const fnCode = indexSrc.slice(start, end);

  async function runCase({ ok, status, contentType, jsonBody, jsonThrows = false }) {
    const statusCalls = [];
    let submitHandler = null;
    let loaded = false;
    let storedKey = null;
    const submitBtn = { disabled: false };
    const els = {
      '#secret-unlock-form': {
        addEventListener: (ev, cb) => {
          if (ev === 'submit') submitHandler = cb;
        },
      },
      '#secret-code-input': { value: 'ABCDEFGH2345' },
      '#secret-unlock-submit-btn': submitBtn,
      '#secret-status': {},
      '#secretSaltB64': { value: 'salt' },
      '#secret-lock-container': { classList: { add: () => {} } },
      '#secret-records-container': { classList: { remove: () => {} } },
    };
    const factory = new Function(
      '$', 'getVaultKey1', 'getSecretVaultKey', 'setSecretVaultKey',
      'deriveKeyFromPassword', 'deriveSecretVerifier', 'deriveSecretVaultKey',
      'getCSRFToken', 'showStatus', 'hideStatus', 'loadSecretRecords', 'apiFetch', 'fetch',
      `${fnCode}\nsetupSecretVault();`
    );
    factory(
      (sel) => els[sel] || null,
      () => new Uint8Array([1]),
      () => null,
      (k) => { storedKey = k; },
      async () => new Uint8Array([2]),
      async () => 'verifier',
      async () => new Uint8Array([3]),
      () => 'csrf',
      (_el, msg) => statusCalls.push(msg),
      () => {},
      () => { loaded = true; },
      async () => null,
      async () => ({
        ok,
        status,
        headers: { get: (k) => (k.toLowerCase() === 'content-type' ? contentType : null) },
        json: async () => {
          if (jsonThrows) throw new Error('invalid json');
          return jsonBody;
        },
      })
    );
    await submitHandler({ preventDefault: () => {} });
    return { lastMsg: statusCalls.at(-1), loaded, storedKey };
  }

  let r = await runCase({ ok: true, status: 200, contentType: 'application/json', jsonBody: { success: true } });
  assert.equal(r.loaded, true);
  assert.ok(r.storedKey);

  r = await runCase({ ok: true, status: 200, contentType: 'text/html', jsonThrows: true });
  assert.equal(r.loaded, false);
  assert.equal(r.lastMsg, 'Unexpected response while unlocking secret vault.');

  r = await runCase({ ok: false, status: 400, contentType: 'application/json', jsonBody: { error: 'Incorrect secret code.' } });
  assert.equal(r.lastMsg, 'Incorrect secret code.');

  r = await runCase({ ok: false, status: 401, contentType: 'application/json', jsonBody: { error: 'Too many failures. Re-auth required.' } });
  assert.equal(r.lastMsg, 'Too many failures. Re-auth required.');

  r = await runCase({ ok: false, status: 403, contentType: 'application/json', jsonBody: { error: 'Secret vault locked. Try again in 29 minutes.' } });
  assert.equal(r.lastMsg, 'Secret vault locked. Try again in 29 minutes.');

  r = await runCase({ ok: false, status: 403, contentType: 'text/html', jsonThrows: true });
  assert.equal(r.lastMsg, 'Secret vault is locked or requires re-authentication.');

  r = await runCase({ ok: false, status: 429, contentType: 'text/html', jsonThrows: true });
  assert.equal(r.lastMsg, 'Too many attempts. Please wait a minute and try again.');
});

test('loadRecords renders encrypted mode for undecryptable blobs and decrypts valid ones', async () => {
  const start = indexSrc.indexOf('async function loadRecords()');
  const end = indexSrc.indexOf('\nfunction renderRecordList(', start);
  const fnCode = indexSrc.slice(start, end);

  let rendered = null;
  let bannerInjected = false;
  const listEl = {
    innerHTML: '',
    appendChild: () => { bannerInjected = true; },
  };
  const apiData = [
    { id: 'rec_decoy_1', ciphertext: 'QUJDREVGRw==', created_at: '2026-12-25T00:00:00+00:00' },
    { id: 'rec_edited1', ciphertext: 'good', created_at: '2026-12-26T00:00:00+00:00' },
  ];
  const prevDoc = globalThis.document;
  globalThis.document = {
    createElement: () => ({ innerHTML: '', firstElementChild: {}, style: {} }),
  };
  try {
    const factory = new Function(
      '$', 'getVaultKey1', 'apiFetch', 'decryptRecord', 'renderRecordList', 'escapeHtml',
      `let cachedNormalRecords = [];\n${fnCode}\nreturn loadRecords;`
    );
    const loadRecords = factory(
      (sel) => (sel === '#record-list' ? listEl : null),
      () => new Uint8Array([1]),
      async () => apiData,
      async (_k, ct) => {
        if (ct === 'good') return { title: 'Edited By Attacker', notes: 'Own note', files: [] };
        throw new Error('OperationError');
      },
      (list) => { rendered = list; },
      (s) => s
    );

    await loadRecords();
    assert.equal(bannerInjected, true);
    assert.equal(rendered.length, 2);
    assert.equal(rendered[0].title, '🔒 Encrypted Record (rec_decoy_1)');
    assert.equal(rendered[0].isEncrypted, true);
    assert.equal(rendered[0].notes, '[Raw Ciphertext Payload]\nQUJDREVGRw==');
    assert.equal(rendered[1].title, 'Edited By Attacker');
    assert.equal(rendered[1].isEncrypted, false);
  } finally {
    globalThis.document = prevDoc;
  }
});

test('setupDeleteAccountModal requires ok JSON and shows real error messages', async () => {
  const start = indexSrc.indexOf('function setupDeleteAccountModal()');
  const endRel = indexSrc.slice(start).search(/\r?\n\/\/ ═+\r?\n\/\/ INITIALIZATION/);
  assert.ok(start >= 0 && endRel > 0, 'failed to slice setupDeleteAccountModal');
  const fnCode = indexSrc.slice(start, start + endRel);

  async function runCase({ ok, status, contentType, jsonBody }) {
    const msgs = [];
    let submitHandler = null;
    let cleared = false;
    const submitBtn = { disabled: false };
    const els = {
      '#delete-account-modal': { classList: { remove: () => {}, add: () => {} } },
      '#delete-account-form': { addEventListener: (ev, cb) => { if (ev === 'submit') submitHandler = cb; } },
      '#delete-account-password': { value: 'StrongPass!12' },
      '#delete-account-status': {},
      '#delete-account-confirm-btn': submitBtn,
      '#saltB64': { value: 'salt' },
    };
    const prevWin = globalThis.window;
    globalThis.window = { addEventListener: () => {}, location: { href: '/vault' } };
    try {
      const factory = new Function(
        '$', 'showStatus', 'deriveKeyFromPassword', 'deriveLoginVerifier',
        'getCSRFToken', 'clearVaultKeys', 'fetch',
        `${fnCode}\nsetupDeleteAccountModal();`
      );
      factory(
        (sel) => els[sel] || null,
        (_el, msg) => msgs.push(msg),
        async () => new Uint8Array([1]),
        async () => 'verifier',
        () => 'csrf',
        () => { cleared = true; },
        async () => ({
          ok,
          status,
          headers: { get: (k) => (k.toLowerCase() === 'content-type' ? contentType : null) },
          json: async () => jsonBody,
        })
      );
      await submitHandler({ preventDefault: () => {} });
      return { lastMsg: msgs.at(-1), cleared, href: globalThis.window.location.href };
    } finally {
      globalThis.window = prevWin;
    }
  }

  let r = await runCase({ ok: true, status: 200, contentType: 'application/json', jsonBody: { ok: true } });
  assert.equal(r.cleared, true);
  assert.equal(r.href, '/login');

  r = await runCase({ ok: true, status: 200, contentType: 'text/html', jsonBody: {} });
  assert.equal(r.cleared, false);
  assert.equal(r.href, '/vault');

  r = await runCase({ ok: false, status: 403, contentType: 'application/json', jsonBody: { error: 'Please unlock your vault first.' } });
  assert.equal(r.cleared, false);
  assert.equal(r.lastMsg, 'Please unlock your vault first.');

  r = await runCase({ ok: false, status: 429, contentType: 'text/html', jsonBody: {} });
  assert.equal(r.cleared, false);
  assert.equal(r.lastMsg, 'Too many attempts. Please wait a minute and try again.');
});

test('setupChangePassword unlocks secret vault when secret code is supplied while locked', async () => {
  const start = indexSrc.indexOf('function setupChangePassword()');
  const endRel = indexSrc.slice(start).search(/\r?\n\/\/ ═+\r?\n\/\/ ACCOUNT SETTINGS/);
  assert.ok(start >= 0 && endRel > 0, 'failed to slice setupChangePassword');
  const fnCode = indexSrc.slice(start, start + endRel);
  assert.ok(fnCode.includes("fetch('/secret/unlock'"));
  assert.ok(fnCode.includes('setSecretVaultKey(oldSecretKey)'));
});

test('login.html inline module script parses and templates have valid SRI importmaps', () => {
  const loginHtml = fs.readFileSync(path.join(ROOT, 'templates', 'login.html'), 'utf8');
  const scriptMatch = loginHtml.match(/<script[^>]*type="module">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);
  new Function(scriptMatch[1].replace(/^\s*import\s+[\s\S]*?;\s*/m, ''));

  const expectedSri =
    'sha384-' +
    crypto.createHash('sha384').update(fs.readFileSync(path.join(ROOT, 'static', 'vendor', 'hash-wasm.js'))).digest('base64');

  for (const tplName of ['base.html', 'set_password.html']) {
    const html = fs.readFileSync(path.join(ROOT, 'templates', tplName), 'utf8');
    assert.ok(html.includes(`integrity="${expectedSri}"`), `missing modulepreload SRI in ${tplName}`);
    const m = html.match(/<script[^>]*type="importmap">([\s\S]*?)<\/script>/);
    assert.ok(m, `missing importmap in ${tplName}`);
    const jsonStr = m[1].replaceAll(
      "{{ url_for('static', filename='vendor/hash-wasm.js') }}",
      '/static/vendor/hash-wasm.js'
    );
    const parsed = JSON.parse(jsonStr);
    assert.equal(parsed.integrity['/static/vendor/hash-wasm.js'], expectedSri);
  }
});
