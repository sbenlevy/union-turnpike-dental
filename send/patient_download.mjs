// Patient-side download core — the logic download-page/app.js runs in
// the browser, factored so the E2E test drives the exact same code.
//
// Flow: ask the relay to release the ciphertext (DOB check happens
// relay-side), decrypt locally with the key from the URL fragment,
// verify the SHA-256 against the manifest, and only then report the
// download complete — which flips the office tracker to Downloaded
// and deletes the ciphertext from the relay.
//
// In the browser, `relay` is a thin fetch adapter to the Worker
// endpoints; in the test it is the local RelayStore. Either way this
// core never sends the key anywhere: it only uses it locally.

import { decryptBytes, sha256Hex, base64UrlToBytes } from './crypto.mjs';

export async function performDownload({ relay, tracker = null, deliveryId, dob, keyBase64Url, now = new Date() }) {
  if (!deliveryId || !dob || !keyBase64Url) {
    throw new Error('deliveryId, dob and the link key are all required');
  }
  // 1. DOB-gated release (generic refusal propagates unchanged).
  const { ciphertext, iv, manifest } = await relay.release(deliveryId, dob, now);

  // 2. Decrypt in this process/browser only.
  const plaintext = await decryptBytes(ciphertext, iv, base64UrlToBytes(keyBase64Url));

  // 3. Verify integrity against the manifest before trusting the file.
  const actualSha = await sha256Hex(plaintext);
  if (actualSha !== manifest.sha256) {
    throw new Error('sha256_mismatch');
  }
  if (plaintext.length !== manifest.sizeBytes) {
    throw new Error('size_mismatch');
  }

  // 4. Download complete: notify the office tracker and purge the
  //    ciphertext from the relay (single-download semantics).
  //    Production: the relay notifies the office tracker (webhook /
  //    poll); here the injected tracker stands in for that receipt.
  if (tracker) await tracker.markDownloaded(deliveryId, now.toISOString());
  if (typeof relay.deleteDelivery === 'function') await relay.deleteDelivery(deliveryId);

  return { plaintext, manifest };
}
