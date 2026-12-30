// 0.288 (§295, sec.integration-key-scopes; ClientSt0r feature 17, vault
// separation): credential sentinels for the payload tests.
//
// seedVaultSentinels() writes a distinct, recognisable random value into every
// column of one computer that holds a credential or a credential's digest: the
// RustDesk password (and the staged and candidate ones), the device secret's
// digests (current, candidate, pending, retired, enrolment), the tray key and
// its digest, a per-user tray key, and a local administrator password escrow
// (sealed ciphertext, its digest and commitment). A suite then reads every
// answer an integration or an API key can get and asks findSentinels() whether
// any of those values, or any part of one 16 characters or longer, appears in
// it. None may: not the plaintext, not the ciphertext, not a digest.
//
// Scratch databases only (the suites that call this refuse any other).
import { randomBytes } from 'node:crypto';

const hex = (n) => randomBytes(n).toString('hex');

/** Returns { values: string[], cleanup() } for one computer. */
export async function seedVaultSentinels(prisma, { tenantId, customerId, endpointId, rustdeskId }) {
  const v = {
    permanentPassword: `VLTPW${hex(20)}`,
    pendingPassword: `VLTPP${hex(20)}`,
    candidatePassword: `VLTCP${hex(20)}`,
    agentSecretHash: hex(32),
    candidateSecretHash: hex(32),
    pendingSecretHash: hex(32),
    retiredSecretHash: hex(32),
    enrolmentSecretSha256: hex(32),
    trayKeyId: hex(12),
    trayKeyHash: hex(32),
    trayUserKeyId: hex(12),
    trayUserKeyHash: hex(32),
    escrowSealed: `VLTES${hex(40)}`,
    escrowSha: hex(32),
    escrowCommitment: hex(32),
  };
  const node = await prisma.rustdeskNode.findUnique({ where: { endpointId } });
  const nodeData = {
    permanentPassword: v.permanentPassword, pendingPassword: v.pendingPassword, candidatePassword: v.candidatePassword,
    agentSecretHash: v.agentSecretHash, candidateSecretHash: v.candidateSecretHash, pendingSecretHash: v.pendingSecretHash,
    retiredSecretHash: v.retiredSecretHash, enrolmentSecretSha256: v.enrolmentSecretSha256,
    // A pending digest exists only during a requested rotation (RustdeskNode_pending_secret_requested).
    secretRotationRequestedAt: new Date(), secretRotationRequestedById: 'vault-sentinel', pendingSecretAt: new Date(),
  };
  const before = node ? Object.fromEntries(Object.keys(nodeData).map((k) => [k, node[k]])) : null;
  if (node) await prisma.rustdeskNode.update({ where: { endpointId }, data: nodeData });
  else await prisma.rustdeskNode.create({ data: { tenantId, endpointId, rustdeskId: rustdeskId ?? String(100000000 + ((Math.random() * 899999999) | 0)), ...nodeData } });
  await prisma.endpoint.update({ where: { id: endpointId }, data: { trayKeyId: v.trayKeyId, trayKeyHash: v.trayKeyHash, trayPairedAt: new Date() } });
  const uk = await prisma.trayUserKey.create({ data: { endpointId, localUser: 'VLTUSER', keyId: v.trayUserKeyId, keyHash: v.trayUserKeyHash } });
  const esc = await prisma.localAdminEscrow.create({ data: {
    tenantId, customerId, endpointId, jobId: hex(16), accountName: 'rem0te-admin', keyId: `k-${hex(4)}`,
    sealed: v.escrowSealed, ciphertextSha256: v.escrowSha, commitment: v.escrowCommitment, state: 'current', confirmedAt: new Date(),
  } });
  return {
    values: Object.values(v),
    named: v,
    async cleanup() {
      await prisma.localAdminEscrow.delete({ where: { id: esc.id } }).catch(() => {});
      await prisma.trayUserKey.delete({ where: { id: uk.id } }).catch(() => {});
      await prisma.endpoint.update({ where: { id: endpointId }, data: { trayKeyId: null, trayKeyHash: null, trayPairedAt: null } }).catch(() => {});
      if (before) await prisma.rustdeskNode.update({ where: { endpointId }, data: before }).catch(() => {});
      else await prisma.rustdeskNode.delete({ where: { endpointId } }).catch(() => {});
    },
  };
}

/**
 * The sentinels found in `text` (a value, or any 16-character piece of one:
 * a digest cut short or a password re-encoded around it still counts).
 */
export function findSentinels(text, values) {
  const s = typeof text === 'string' ? text : JSON.stringify(text ?? null);
  const hits = [];
  for (const v of values) {
    let hit = s.includes(v);
    for (let i = 0; !hit && i + 16 <= v.length; i += 8) hit = s.includes(v.slice(i, i + 16));
    if (hit) hits.push(v.slice(0, 8));
  }
  return hits;
}
