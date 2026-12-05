// Unified patient portal page (production).
//
// One link (?pid=<portalId>#k=<key>) opens everything the office has
// for this patient in this session:
//   1. an encrypted message from the office (decrypted on-device),
//   2. documents the office sent (each released once, DOB-gated,
//      decrypted on-device, SHA-256 verified),
//   3. documents the office requested — each links to the EXISTING
//      upload page with its code prefilled (the proven inbound flow;
//      deliberately not rewritten here),
//   4. a reply box: the message is encrypted in-browser with the
//      office OpenPGP public key and relayed as ciphertext only.
// The DOB is kept in page memory only, for the gate/release/reply
// calls. Every failure shows ONE generic message.

import * as openpgp from './vendor/openpgp.min.mjs';
import { parseKeyFragment } from './crypto.mjs';
import { portalOpen, decryptOfficeMessage, downloadDocument, sendReply } from './portal_client.mjs';

const RELAY_BASE = 'https://secure-doc-send-relay.uniontpkedental.workers.dev';
const UPLOAD_PAGE = '../upload/';

const $ = (id) => document.getElementById(id);
const status = $('status');
const params = new URLSearchParams(location.search);
const portalId = params.get('pid');
const keyBase64Url = parseKeyFragment(location.hash);
let dob = null;
let opened = null;

async function post(path, body) {
  try {
    const res = await fetch(RELAY_BASE + path, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
    return await res.json().catch(() => null);
  } catch { return null; }
}

function genericFail(el) {
  el.textContent = 'We could not open this. Please check your date of birth, or call the office for a new link.';
}

$('open').addEventListener('click', async () => {
  dob = $('dob').value;
  if (!portalId || !keyBase64Url || !dob) { genericFail(status); return; }
  status.textContent = 'Opening…';
  try {
    opened = await portalOpen(post, portalId, dob);
  } catch { genericFail(status); return; }
  status.textContent = '';
  $('gate').querySelector('button').disabled = true;

  // 1. Office message
  try {
    const msg = await decryptOfficeMessage(opened, keyBase64Url);
    if (msg) { $('office-message').textContent = msg; $('sec-message').hidden = false; }
  } catch { /* a bad key fails the whole page below */ }

  // 2. Downloads
  if (opened.downloads.length) {
    const box = $('downloads');
    for (const d of opened.downloads) {
      const div = document.createElement('div'); div.className = 'doc';
      const label = document.createElement('div');
      label.textContent = (d.category ? d.category + ' — ' : '') + (d.originalFilename || 'Document') +
        (d.note ? ' (' + d.note + ')' : '') + (d.downloaded ? ' — already downloaded' : '');
      div.appendChild(label);
      if (!d.downloaded) {
        const btn = document.createElement('button'); btn.type = 'button'; btn.textContent = 'Download';
        const st = document.createElement('p'); st.className = 'item-status'; st.setAttribute('role', 'status');
        btn.addEventListener('click', async () => {
          btn.disabled = true; st.textContent = 'Checking and decrypting on your device…';
          try {
            const { plaintext, manifest } = await downloadDocument(post, d.deliveryId, dob, keyBase64Url);
            const a = document.createElement('a');
            a.href = URL.createObjectURL(new Blob([plaintext]));
            a.download = manifest.originalFilename; a.click();
            URL.revokeObjectURL(a.href);
            st.textContent = 'Your document has downloaded.';
          } catch { genericFail(st); btn.disabled = false; }
        });
        div.append(btn, st);
      }
      box.appendChild(div);
    }
    $('sec-downloads').hidden = false;
  }

  // 3. Requested documents -> existing upload page, code prefilled
  if (opened.requests.length) {
    const box = $('requests');
    for (const r of opened.requests) {
      const div = document.createElement('div'); div.className = 'doc';
      const a = document.createElement('a');
      a.href = UPLOAD_PAGE + '?code=' + encodeURIComponent(r.code);
      a.textContent = 'Send: ' + (r.category || 'Document') + (r.note ? ' (' + r.note + ')' : '');
      div.appendChild(a);
      box.appendChild(div);
    }
    $('sec-requests').hidden = false;
  }

  // 4. Reply
  $('sec-reply').hidden = false;
});

$('reply-send').addEventListener('click', async () => {
  const st = $('reply-status');
  const text = $('reply-text').value.trim();
  if (!text || !opened) { st.textContent = 'Write a message first.'; return; }
  st.textContent = 'Encrypting and sending…';
  try {
    const pub = await (await fetch('./public-key.asc')).text();
    await sendReply(post, {
      openpgp, publicKeyArmored: pub, portalId, dob,
      patientName: opened.patientName, patientRecordId: opened.patientRecordId ?? null,
      text,
    });
    $('reply-text').value = '';
    st.textContent = 'Your message was sent securely.';
  } catch { genericFail(st); }
});
