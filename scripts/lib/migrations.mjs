/**
 * What a database migration is (0.234, §228), for
 * scripts/check-migration-integrity.mjs.
 *
 * Prisma applies every directory under apps/api/prisma/migrations that holds
 * a migration.sql, in name order. release-evidence.mjs classifies the ones
 * named NNNN_name, and the integrity check refuses any other name, so the two
 * never disagree about which directories are migrations. release-evidence.mjs
 * imports only node: modules (§154), so it repeats isMigrationDir, and
 * check-security-invariants.mjs §228 checks the two agree.
 */
import { createHash } from 'node:crypto';

export const MIGRATIONS_DIR = 'apps/api/prisma/migrations';
export const MIGRATION_HASHES = 'apps/api/prisma/migration-hashes.json';

/** A migration directory's name: four digits, an underscore, then its name. */
export const isMigrationDir = (name) => /^\d{4}_[A-Za-z0-9_]+$/.test(name);

/** SHA-256 of a migration.sql's exact bytes: a Buffer, never a decoded or normalised string. */
export function migrationSha256(bytes) {
  if (!Buffer.isBuffer(bytes)) throw new TypeError('migrationSha256 takes the file\'s bytes as a Buffer');
  return createHash('sha256').update(bytes).digest('hex');
}
