// Patient-side portal core — the logic portal/app.js runs in the
// browser, factored so the round-trip test drives the exact same code.
// `post(path, body)` is injected: in the browser it is a fetch adapter
// to the send relay; in tests it calls the Worker handler directly.
// The decryption key (from the link fragment) is only ever used
// locally; the DOB is sent to the relay only as the gate credential.

import { decryptBytes, sha256Hex, base64UrlToBytes, bytesToBase64Url } from './crypto.mjs';
import { encryptPortalMessage } from './portal_encrypt.mjs';

export const GENERIC_ERROR = 'release_refused';

export async function portalOpen(post, portalId, dob) {
  const data = await post('/portal-open', { portalId, dob });
  if (!data || data.ok !== true) throw new Error(GENERIC_ERROR);
  return data;
}

export async function decryptOfficeMessage(openResult, keyBase64Url) {
  if (!openResult.officeMessage) return null;
  const pt = await decryptBytes(
    base64UrlToBytes(openResult.officeMessage.ciphertextBase64Url),
    base64UrlToBytes(openResult.officeMessage.ivBase64Url),
    base64UrlToBytes(keyBase64Url),
  );
  return new TextDecoder().decode(pt);
}

export async function downloadDocument(post, deliveryId, dob, keyBase64Url) {
  const data = await post('/release', { deliveryId, dob });
  if (!data || data.ok !== true) throw new Error(GENERIC_ERROR);
  const plaintext = await decryptBytes(
    base64UrlToBytes(data.ciphertextBase64Url),
    base64UrlToBytes(data.ivBase64Url),
    base64UrlToBytes(keyBase64Url),
  );
  const actualSha = await sha256Hex(plaintext);
  if (actualSha !== data.manifest.sha256) throw new Error('sha256_mismatch');
  if (plaintext.length !== data.manifest.sizeBytes) throw new Error('size_mismatch');
  return { plaintext, manifest: data.manifest };
}

export async function sendReply(post, { openpgp, publicKeyArmored, portalId, dob, patientName, patientRecordId, text }) {
  const { ciphertext, manifest } = await encryptPortalMessage(openpgp, publicKeyArmored, {
    portalId, patientName, patientRecordId, text,
  });
  const data = await post('/portal-reply', {
    portalId, dob, manifest, ciphertextBase64Url: bytesToBase64Url(ciphertext),
  });
  if (!data || data.ok !== true) throw new Error((data && data.error) || GENERIC_ERROR);
  return { manifest };
}
