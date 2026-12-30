import type { Prisma, ConnectConnection } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { assetSuggestionBasis, basisAcceptable, type HubAsset, type LocalAsset } from './connect-local-policy';

type Tx = Prisma.TransactionClient;

/**
 * Record a suggested link between a computer here and the hub's asset id
 * (0.287, §294, connect.asset-links). Groundwork for K5
 * (msp-endpoint-inventory/1 and msp-asset/1, upstream agit8or-connect #39 and
 * #43): nothing calls it outside the tests until K5 receives assets, and
 * nothing is ever linked by it. Only a suggestion is written, and only when
 * assetSuggestionBasis finds a strong identifier that matches (never a
 * hostname, address or MAC alone, and never against a disagreeing strong
 * one); the database refuses any other basis, a computer of another business
 * and a business not linked on that connection. A dismissed or decided pair
 * is never suggested again (the unique key keeps the person's decision).
 */
export async function suggestAssetLink(tx: Tx, c: Pick<ConnectConnection, 'id' | 'tenantId' | 'remoteInstallationId'>, customerId: string, local: LocalAsset, hub: HubAsset): Promise<{ id: string; basis: string[] } | null> {
  const basis = assetSuggestionBasis(local, hub);
  if (!basis || !basisAcceptable(basis) || !c.remoteInstallationId || typeof hub.assetId !== 'string' || !hub.assetId || hub.assetId.length > 128) return null;
  const id = randomUUID();
  const n = await tx.$executeRaw`INSERT INTO "ConnectAssetLink" ("id", "tenantId", "connectionId", "customerId", "endpointId", "peerInstallation", "remoteAssetId", "status", "basis")
    VALUES (${id}, ${c.tenantId}, ${c.id}, ${customerId}, ${local.endpointId}, ${c.remoteInstallationId}, ${hub.assetId}, 'suggested', ${basis}::text[])
    ON CONFLICT ("connectionId", "endpointId", "remoteAssetId") DO NOTHING`;
  return n === 1 ? { id, basis } : null;
}

