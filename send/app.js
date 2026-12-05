// Standalone secure-document download page (production). The unified
// portal (../portal/) is the primary patient entry; this page serves
// direct single-document links (?id=<deliveryId>#k=<key>).
import { parseKeyFragment, base64UrlToBytes } from './crypto.mjs';
import { performDownload } from './patient_download.mjs';

const RELAY_BASE = 'https://secure-doc-send-relay.uniontpkedental.workers.dev/release';
const status = document.getElementById('status');
const params = new URLSearchParams(location.search);
const deliveryId = params.get('id');
const keyBase64Url = parseKeyFragment(location.hash);

const relay = {
  async release(id, dob) {
    let data = null;
    try {
      const res = await fetch(RELAY_BASE, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ deliveryId: id, dob }),
      });
      data = await res.json().catch(() => null);
    } catch { /* network failure collapses to the generic refusal */ }
    if (!data || data.ok !== true) throw new Error('release_refused');
    return {
      ciphertext: base64UrlToBytes(data.ciphertextBase64Url),
      iv: base64UrlToBytes(data.ivBase64Url),
      manifest: data.manifest,
    };
  },
};

document.getElementById('download').addEventListener('click', async () => {
  const dob = document.getElementById('dob').value;
  if (!deliveryId || !keyBase64Url || !dob) {
    status.textContent = 'This link is incomplete. Please use the link exactly as the office sent it.';
    return;
  }
  try {
    status.textContent = 'Checking and decrypting on your device…';
    const { plaintext, manifest } = await performDownload({ relay, deliveryId, dob, keyBase64Url });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([plaintext]));
    a.download = manifest.originalFilename;
    a.click();
    URL.revokeObjectURL(a.href);
    status.textContent = 'Your document has downloaded.';
  } catch {
    status.textContent = 'We could not open this document. Please check your date of birth, or call the office for a new link.';
  }
});
