// Lab harness (0.155), not product code: load the API's pure TypeScript
// modules straight from apps/api/src under Node's type stripping, with no
// install and no build. The modules import each other by extensionless
// relative paths ('./vulnerabilities'), which Node's resolver does not
// complete; this hook adds `.ts` to such a specifier when the file exists.
// Nothing else is resolved differently.
//
//   import { loadTs } from '../ts-hooks.mjs';
//   const m = await loadTs('apps/api/src/security-center/vuln-msrc.ts');
//
// Run with: node --experimental-strip-types --no-warnings <lab script>

import { registerHooks } from 'node:module';
import { existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve, join } from 'node:path';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

registerHooks({
  resolve(specifier, context, next) {
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && !/\.[cm]?[jt]s$/.test(specifier) && context.parentURL?.startsWith('file:')) {
      const p = resolve(dirname(fileURLToPath(context.parentURL)), `${specifier}.ts`);
      if (existsSync(p)) return next(pathToFileURL(p).href, context);
    }
    return next(specifier, context);
  },
});

/** Import a module of the repository by its path from the root. */
export const loadTs = (rel) => import(pathToFileURL(join(root, rel)).href);
export const repoRoot = root;
