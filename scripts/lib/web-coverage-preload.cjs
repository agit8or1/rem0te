'use strict';
/**
 * Web unit-suite coverage (0.307, quality.coverage-web-agent): loaded with
 * `node --require` by scripts/quality-measure.mjs, never by CI's check job.
 *
 * The web unit suites read apps/web TypeScript, transpile it with
 * ts.transpileModule and evaluate it with `new Function`, so V8 sees code
 * with no file behind it and NODE_V8_COVERAGE cannot attribute it. Without
 * changing a suite, this:
 *   1. remembers which apps/web .ts/.tsx file each read text came from;
 *   2. transpiles that text again, with an inline source map naming the file;
 *   3. evaluates that copy with vm.compileFunction under a file written to
 *      WEB_COVERAGE_SRC, so the coverage names that file and c8 maps it back
 *      to the TypeScript through the source map.
 * Code that is not a transpiled apps/web file is evaluated exactly as before.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const vm = require('node:vm');
const { createRequire, syncBuiltinESMExports } = require('node:module');

const ROOT = path.resolve(__dirname, '..', '..');
const WEB = path.join(ROOT, 'apps', 'web');
const OUT = process.env.WEB_COVERAGE_SRC;
const WEB_TS = /[\\/]apps[\\/]web[\\/](?:lib|app|components)[\\/].*\.tsx?$/;

if (OUT) {
  fs.mkdirSync(OUT, { recursive: true });
  const sourceOf = new Map(); // TypeScript text -> its absolute path
  const compiled = new Map(); // transpiled text -> its mapped copy and the file written for it

  const readFileSync = fs.readFileSync;
  fs.readFileSync = function patchedRead(p, ...rest) {
    const r = readFileSync.call(this, p, ...rest);
    if (typeof p === 'string' && WEB_TS.test(path.resolve(p))) {
      const text = typeof r === 'string' ? r : r.toString('utf8');
      sourceOf.set(text, path.resolve(p));
    }
    return r;
  };
  syncBuiltinESMExports();

  // typescript's exports are getters: the cached module's exports become a
  // view of them with transpileModule replaced.
  const webRequire = createRequire(path.join(WEB, 'package.json'));
  const ts = webRequire('typescript');
  const transpile = ts.transpileModule;
  // The caller gets exactly the output it would have had; the copy with the
  // inline source map is what `new Function` below compiles in its place, so
  // a suite that does anything else with the text (a data: import, a regex)
  // sees no difference.
  const patchedTranspile = function patchedTranspile(input, options = {}) {
    const out = transpile.call(this, input, options);
    const file = sourceOf.get(input);
    if (!file) return out;
    const text = transpile.call(this, input, {
      ...options, fileName: file,
      compilerOptions: { ...(options.compilerOptions ?? {}), sourceMap: false, inlineSourceMap: true, inlineSources: true },
    }).outputText;
    // TypeScript names the source relative to the output; the output lives
    // elsewhere, so the map names the TypeScript file by its absolute path.
    const MARK = '//# sourceMappingURL=data:application/json;base64,';
    const at = text.lastIndexOf(MARK);
    if (at < 0) return out;
    const map = JSON.parse(Buffer.from(text.slice(at + MARK.length).trim(), 'base64').toString('utf8'));
    map.sources = [file];
    delete map.sourceRoot;
    const mapped = `${text.slice(0, at)}${MARK}${Buffer.from(JSON.stringify(map)).toString('base64')}\n`;
    const name = path.join(OUT, `${crypto.createHash('sha256').update(mapped).digest('hex').slice(0, 16)}.js`);
    fs.writeFileSync(name, mapped);
    compiled.set(out.outputText, { name, mapped });
    return out;
  };
  webRequire.cache[webRequire.resolve('typescript')].exports = new Proxy(ts, {
    get: (t, k) => (k === 'transpileModule' ? patchedTranspile : t[k]),
  });

  const Original = Function;
  const build = (args) => {
    const body = args.length ? String(args[args.length - 1]) : '';
    const c = compiled.get(body);
    if (!c) return null;
    const params = args.slice(0, -1).flatMap((a) => String(a).split(',').map((s) => s.trim()).filter(Boolean));
    return vm.compileFunction(c.mapped, params, { filename: c.name });
  };
  globalThis.Function = new Proxy(Original, {
    construct(target, args) { return build(args) ?? Reflect.construct(target, args); },
    apply(target, self, args) { return build(args) ?? Reflect.apply(target, self, args); },
  });
}
