// The permanent-password fallback allowed server-wide, for the test suites
// that connect the Legacy way (0.162, §153).
//
// From 0.162 the permanent RustDesk password is handed out only where a
// remote access policy allows it, and no policy means off. Migration 0147
// allowed it for every business that existed, but a test database is
// migrated empty and its businesses are made afterwards, so the suites that
// reveal a password or connect with one need it allowed explicitly: one
// global RemoteAccessPolicy row saying `allowed`.
//
//   import { allowPasswordFallback } from './lib/password-fallback.mjs';
//   await allowPasswordFallback(prisma);
//
// or, from run-e2e.sh, before any suite starts:
//
//   node scripts/lib/password-fallback.mjs
//
// e2e-remote-access.mjs removes the row while it proves the default, and
// puts it back. It refuses any database whose name does not contain
// "scratch" or "test": it writes policy.
import { pathToFileURL } from 'node:url';

function refuseUnlessScratch() {
  const name = (process.env.DATABASE_URL ?? '').split('/').pop()?.split('?')[0] ?? '';
  if (!/scratch|test/.test(name)) throw new Error(`password-fallback: refusing database "${name}": its name must contain "scratch" or "test"`);
}

/** Upsert the one global policy as `allowed`. */
export async function allowPasswordFallback(prisma) {
  refuseUnlessScratch();
  const row = await prisma.remoteAccessPolicy.findFirst({ where: { scope: 'global' }, select: { id: true } });
  if (row) await prisma.remoteAccessPolicy.update({ where: { id: row.id }, data: { passwordFallback: 'allowed' } });
  else await prisma.remoteAccessPolicy.create({ data: { scope: 'global', passwordFallback: 'allowed' } });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient();
  try {
    await allowPasswordFallback(prisma);
    console.log('remote access policy: the permanent-password fallback allowed server-wide (test database)');
  } catch (e) {
    console.error(String(e?.message ?? e));
    process.exitCode = 1;
  } finally {
    await prisma.$disconnect();
  }
}
