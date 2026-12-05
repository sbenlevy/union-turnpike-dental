// Patient -> office encryption for portal replies — the SAME scheme as
// the inbound upload page (shared/encrypt.mjs in secure-doc-upload):
// OpenPGP to the office public key, binary format, with a manifest the
// office decrypt-and-file agent already understands. The portal stamps
// the portalId as both uploadCode and requestId so the agent's audit
// entry ties the filed message back to this portal thread, and the
// category 'Secure Message' so it files as
// "Secure Message - <filename>" in the patient's folder.

export async function sha256Hex(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function encryptPortalMessage(openpgp, publicKeyArmored, {
  portalId, patientName, patientRecordId = null, text,
}) {
  const fileBytes = new TextEncoder().encode(text);
  const originalFilename = 'Secure Message.txt';
  const sha256 = await sha256Hex(fileBytes);
  const publicKey = await openpgp.readKey({ armoredKey: publicKeyArmored });
  const message = await openpgp.createMessage({ binary: fileBytes, filename: originalFilename });
  const ciphertext = await openpgp.encrypt({ message, encryptionKeys: publicKey, format: 'binary' });
  const manifest = {
    version: 1,
    kind: 'portal-message',
    uploadCode: portalId,
    patientName,
    originalFilename,
    sha256,
    sizeBytes: fileBytes.length,
    createdAt: new Date().toISOString(),
    category: 'Secure Message',
    requestId: portalId,
    ...(patientRecordId ? { patientRecordId } : {}),
  };
  return { ciphertext: new Uint8Array(ciphertext), manifest };
}
