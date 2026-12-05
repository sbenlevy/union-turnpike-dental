// Shared crypto — the SINGLE code path used by BOTH the office side
// (office/create_delivery.mjs), the patient download page
// (download-page/) and the Node E2E test (test/e2e_test.mjs).
//
// Uses only WebCrypto (globalThis.crypto.subtle), available identically
// in modern browsers and Node >= 19, and Node built-ins. No dependencies.
//
// Scheme: per-delivery random AES-256-GCM key.
//   - The key is generated on the trusted office host for ONE delivery.
//   - Only ciphertext + IV ever go to the relay.
//   - The key travels ONLY in the patient link's URL fragment
//     (#k=...). Fragments are never sent to a server in an HTTP request,
//     never appear in server logs, and are read only by the page's JS.
//   - The office retains the original plaintext, so losing a delivery
//     key loses only that delivery — it can simply be re-sent.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

export function bytesToBase64Url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(bytes) {
  const digest = await subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** Generate a fresh random per-delivery key. Returns { raw, base64Url }. */
export async function generateDeliveryKey() {
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const raw = new Uint8Array(await subtle.exportKey('raw', key));
  return { raw, base64Url: bytesToBase64Url(raw) };
}

async function importKey(raw) {
  if (raw.length !== 32) throw new Error('AES-256 key must be 32 bytes');
  return subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** Encrypt plaintext bytes. Returns { ciphertext: Uint8Array, iv: Uint8Array }. */
export async function encryptBytes(fileBytes, keyRaw) {
  const key = await importKey(keyRaw);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, fileBytes);
  return { ciphertext: new Uint8Array(ct), iv };
}

/** Decrypt ciphertext bytes. Throws if the key is wrong or data was tampered with (GCM tag). */
export async function decryptBytes(ciphertext, iv, keyRaw) {
  const key = await importKey(keyRaw);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return new Uint8Array(pt);
}

// --- DOB gate -------------------------------------------------------------
// The relay stores ONLY a salted hash of the patient's date of birth.
// DOB format is normalised to YYYY-MM-DD before hashing.

export function normaliseDob(dob) {
  if (typeof dob !== 'string') return null;
  const m = dob.trim().match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return null;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
  if (d.getUTCFullYear() !== +m[1] || d.getUTCMonth() !== +m[2] - 1 || d.getUTCDate() !== +m[3]) return null;
  return `${m[1]}-${m[2]}-${m[3]}`;
}

export function randomSaltHex(bytesLen = 16) {
  const b = globalThis.crypto.getRandomValues(new Uint8Array(bytesLen));
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}

export async function hashDob(dob, saltHex) {
  const norm = normaliseDob(dob);
  if (!norm) throw new Error('DOB must be YYYY-MM-DD');
  return sha256Hex(enc.encode(`${saltHex}:${norm}`));
}

export async function verifyDob(dob, saltHex, expectedHashHex) {
  if (!normaliseDob(dob)) return false;
  const actual = await hashDob(dob, saltHex);
  // Constant-length hex comparison; POC uses plain equality on the
  // fixed-length digest (production Worker should use a timing-safe compare).
  return actual === expectedHashHex;
}

/**
 * Build the manifest that travels WITH the ciphertext to the relay.
 * Contains no key, no plaintext, and no DOB (only its salted hash lives
 * in the separate relay record — see relay/store.mjs).
 */
export function buildManifest({ deliveryId, originalFilename, fileBytes, sha256, category, patientDisplayName, createdAt, expiresAt }) {
  return {
    version: 1,
    kind: 'secure-doc-send-poc',
    deliveryId,
    originalFilename,
    sizeBytes: fileBytes.length,
    sha256,
    category: category ?? null,
    patientDisplayName: patientDisplayName ?? null,
    createdAt,
    expiresAt,
  };
}

/** The patient link fragment. The key lives ONLY here. */
export function keyFragment(keyBase64Url) {
  return `#k=${encodeURIComponent(keyBase64Url)}`;
}

/** Parse #k=... from a URL fragment string. Returns base64url key or null. */
export function parseKeyFragment(fragment) {
  if (!fragment) return null;
  const params = new URLSearchParams(fragment.replace(/^#/, ''));
  return params.get('k');
}
