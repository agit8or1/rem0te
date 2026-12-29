// The built-in technician presets, seeded before a suite's fixtures (0.248.1, §248).
//
// The API writes the built-in presets (l1-help-desk, l2-technician,
// l3-senior, ...) and the singleton access policy at start-up
// (security-controls/controls.store.ts, ControlsStore.seed()). A test
// database is migrated empty, so a suite that reads a preset by key to build
// its fixtures before its own API has started finds nothing (TypeError:
// Cannot read properties of null (reading 'id')). In run-e2e.sh an earlier
// suite's API had always seeded them, so it only showed run alone.
//
//   import { seedBuiltInPresets } from './lib/presets.mjs';
//   await seedBuiltInPresets(prisma);
//
// It runs the API's own seed, ControlsStore.seed() from the built
// dist/security-controls/controls.store.js, so there is no second list of
// presets here to drift: whatever the API would create at start-up, this
// creates, and like the API it never overwrites a row that exists.
// e2e-presets.mjs does not call it: it proves the API's start-up seeding.
// It refuses any database whose name does not contain "scratch" or "test".
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));

function controlsStore() {
  for (const base of [path.join(here, '..', '..', 'dist'), path.join(here, '..', '..', 'dist', 'src')]) {
    try { return require(path.join(base, 'security-controls', 'controls.store.js')).ControlsStore; } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; }
  }
  throw new Error('dist/security-controls/controls.store.js not found: run nest build first');
}

function refuseUnlessScratch() {
  const name = (process.env.DATABASE_URL ?? '').split('/').pop()?.split('?')[0] ?? '';
  if (!/scratch|test/.test(name)) throw new Error(`presets: refusing database "${name}": its name must contain "scratch" or "test"`);
}

/** Create the built-in presets (and the access policy) the API would at start-up. Returns how many built-in presets exist. */
export async function seedBuiltInPresets(prisma) {
  refuseUnlessScratch();
  const ControlsStore = controlsStore();
  await new ControlsStore(prisma).seed();
  return prisma.technicianPreset.count({ where: { builtIn: true } });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient();
  try {
    const n = await seedBuiltInPresets(prisma);
    console.log(`technician presets: ${n} built-in presets present`);
  } catch (e) {
    console.error(String(e?.message ?? e));
    process.exitCode = 1;
  } finally {
    await prisma.$disconnect();
  }
}
