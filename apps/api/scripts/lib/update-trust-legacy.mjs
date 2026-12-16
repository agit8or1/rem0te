// The update-trust mode chosen as legacy_allowed, for the test suites that
// drive legacy (standard) agents (0.193).
//
// From 0.193 the mode is a choice. NULL means nobody chose, and
// UpdateTrustService.mode() reads it as signed_only once a signed repository
// is configured (recording that once). Before 0.193 an empty database read
// as legacy_allowed whatever was configured. Many suites start their API
// with a signed repository AND drive legacy agents (reinstall flags, the
// per-computer migration, automatic updates), so a test database says
// legacy_allowed explicitly, exactly as every database read before.
// e2e-signed-updates.mjs proves the new default by clearing it, and puts it
// back.
//
// 0.202 (§194): Legacy allowed is retired. The API refuses to set it, and
// retires a stored one at start-up and on any read, unless it runs under
// NODE_ENV=test with LEGACY_AGENT_CODE_TEST=on (run-e2e.sh, compat-agents.sh
// and e2e-ui.mjs set it). So a stored legacy_allowed means something only to
// an API started with that switch. This clears legacyRetiredAt too (0170's
// CHECK allows it only with signed_only).
//
//   import { chooseLegacyAllowed } from './lib/update-trust-legacy.mjs';
//   await chooseLegacyAllowed(prisma);
//
// or, from run-e2e.sh, before any suite starts:
//
//   node scripts/lib/update-trust-legacy.mjs
//
// It refuses any database whose name does not contain "scratch" or "test":
// it writes the platform's trust setting.
import { pathToFileURL } from 'node:url';

function refuseUnlessScratch() {
  const name = (process.env.DATABASE_URL ?? '').split('/').pop()?.split('?')[0] ?? '';
  if (!/scratch|test/.test(name)) throw new Error(`update-trust-legacy: refusing database "${name}": its name must contain "scratch" or "test"`);
}

/** The singleton's mode set to legacy_allowed (portal migration left as it is). */
export async function chooseLegacyAllowed(prisma) {
  refuseUnlessScratch();
  await prisma.platformSettings.upsert({
    where: { id: 'singleton' },
    update: { updateTrustMode: 'legacy_allowed', legacyRetiredAt: null },
    create: { id: 'singleton', updateTrustMode: 'legacy_allowed' },
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient();
  try {
    await chooseLegacyAllowed(prisma);
    console.log('update trust: legacy_allowed chosen (test database)');
  } catch (e) {
    console.error(String(e?.message ?? e));
    process.exitCode = 1;
  } finally {
    await prisma.$disconnect();
  }
}
