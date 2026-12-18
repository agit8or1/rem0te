/**
 * The static half of the per-route control declarations (0.203, §196,
 * sec.route-inventory-declared-controls): what a route's compiled handler
 * actually calls, so its @StepUp, @SignedApproval and @ObjectScope
 * declarations can be checked against it.
 *
 * It reads apps/api/dist, the same compiled code gen-route-inventory.mjs
 * reads, and follows a handler's calls DEPTH hops deep:
 *
 *   - `this.<prop>.<method>(`  to the injected service's method (the
 *     constructor's parameter types, as Nest resolves them);
 *   - `this.<method>(`         to the class's own (or inherited) method;
 *   - `<name>(`                to a function declared at the top of the
 *                              same compiled file;
 *   - `(0, <mod>_1.<name>)(`   to a function another compiled file of the
 *                              API exports (never into node_modules).
 *
 * In what it reaches it finds:
 *
 *   - step-up keys: `assertFresh(… { action: 'k' })`, `stepUp.assert(req,
 *     'k')`, `new FreshAuthNeeded('k')`, and a catalog key passed to a
 *     wrapper (any function or method whose own body asserts freshness with
 *     a variable action, such as `requireFresh(req, 'k')`);
 *   - signed approval: `createPlan(` or the signer's `submit(` /
 *     `submitRetry(` (a job plan), `submitPolicy(` (a patch policy);
 *   - object-level scope: the assertions on AccessControlService
 *     (`assertEndpointInScope`, `assertEndpointCapabilities`,
 *     `canReachEndpoint`, `canOnEndpoint` → endpoint;
 *     `assertBusinessInScope` → customer; `assertUserInScope`,
 *     `assertMayManage` → user), the scoped where-clauses (`resolveScope`,
 *     `requireScope`, `businessWhere`, `endpointVisibilityWhere`,
 *     `endpointRestrictionWhere` → filtered), a record compared with or
 *     looked up by the caller's own business or user id (→ owner), a record
 *     compared with the calling peer's id (→ peer), and a Platform Admin
 *     assertion (`assertPlatformAdmin`, `assertPlatformPermission`, or
 *     `if (!x.isPlatformAdmin …) throw` → platform). The walk does not
 *     descend into AccessControlService itself.
 *
 * What it cannot see, and therefore never claims: a call made through a
 * variable, a callback handed in from elsewhere, a module or provider
 * resolved by token (forwardRef, @Inject('…')), a call deeper than DEPTH,
 * and whether a found call's result actually constrains the lookup the
 * route makes (a `resolveScope` that is computed and then ignored is still
 * "found"). A found call is reachable from the handler; it is not proof the
 * call runs on every path. It reads dist and loads its provider and
 * controller modules (never a file that is neither, which may be an entry
 * point); nothing else.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

/**
 * How many hops are followed. Twelve is past the fixed point: on 0.203's
 * build the findings stop changing after five, so in practice this is the
 * whole followable call graph from the handler.
 */
export const DEPTH = 12;

/**
 * The scope primitives themselves: their calls are what is looked for, so
 * the walk does not descend into them (assertBusinessInScope calling
 * resolveScope is not the route filtering by scope).
 */
const PRIMITIVES = new Set(['AccessControlService']);

const walk = (dir, test) => readdirSync(dir).flatMap((e) => {
  const f = path.join(dir, e);
  return statSync(f).isDirectory() ? walk(f, test) : test(f) ? [f] : [];
});

/** The text of a balanced `{ … }` block starting at or after `from`. */
function blockAt(text, from) {
  const open = text.indexOf('{', from);
  if (open < 0) return '';
  let d = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === '{') d++;
    else if (c === '}' && --d === 0) return text.slice(from, i + 1);
    else if (c === '"' || c === "'" || c === '`') {
      // Skip a string literal (template literals: no nested `${}` braces counted, good enough for compiled code).
      for (i++; i < text.length && text[i] !== c; i++) if (text[i] === '\\') i++;
    }
  }
  return text.slice(from);
}

/**
 * Index the compiled API: every file's text, its top-level functions, its
 * `require` aliases, and which file each exported class comes from.
 */
export function indexDist(dist, require) {
  const files = new Map();
  const classFile = new Map();
  for (const f of walk(dist, (x) => x.endsWith('.js'))) {
    const text = readFileSync(f, 'utf8');
    const fns = new Map();
    for (const m of text.matchAll(/^(?:async )?function\s+(\w+)\s*\(/gm)) fns.set(m[1], blockAt(text, m.index));
    const aliases = new Map();
    for (const m of text.matchAll(/^const (\w+) = (?:__importDefault\()?require\("(\.[^"]+)"\)/gm)) {
      aliases.set(m[1], path.resolve(path.dirname(f), m[2]).replace(/(\.js)?$/, '.js'));
    }
    files.set(f, { text, fns, aliases });
  }
  const idx = {
    files,
    classFile,
    /** Remember which file a class was loaded from. */
    register(cls, file) { if (!classFile.has(cls)) classFile.set(cls, file); },
  };
  // Load every Nest provider and controller module (and nothing else: a
  // file that is not one may be an entry point that runs when required).
  for (const [f, rec] of files) {
    if (!/common_1\.(?:Injectable|Controller)\)\(/.test(rec.text)) continue;
    const mod = require(f);
    for (const v of Object.values(mod)) if (typeof v === 'function' && /^class\b/.test(Function.prototype.toString.call(v))) idx.register(v, f);
  }
  return idx;
}

/** `this.<prop>` → the injected class, from the compiled constructor and its param types. */
export function injected(cls) {
  const out = new Map();
  const types = Reflect.getMetadata('design:paramtypes', cls) ?? [];
  const ctor = String(cls.prototype.constructor);
  const params = (ctor.match(/constructor\s*\(([^)]*)\)/)?.[1] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  for (const m of ctor.matchAll(/this\.(\w+)\s*=\s*(\w+);/g)) {
    const i = params.indexOf(m[2]);
    if (i >= 0 && typeof types[i] === 'function') out.set(m[1], types[i]);
  }
  return out;
}

export const methodOf = (cls, name) => {
  for (let p = cls?.prototype; p && p !== Object.prototype; p = Object.getPrototypeOf(p)) {
    const d = Object.getOwnPropertyDescriptor(p, name);
    if (d && typeof d.value === 'function') return d.value;
  }
  return undefined;
};

/** The compiled file a class came from, walking up its parents so an inherited method is found in its own file. */
function fileOf(idx, cls) {
  for (let c = cls; c && c !== Function.prototype; c = Object.getPrototypeOf(c)) {
    const f = idx.classFile.get(c);
    if (f) return f;
  }
  return undefined;
}

const JS_WORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'typeof', 'await', 'new', 'super', 'require', 'Promise', 'String', 'Number', 'Boolean', 'Array', 'Object', 'Date', 'Error', 'Map', 'Set', 'BigInt', 'Math', 'JSON', 'parseInt', 'parseFloat', 'isNaN', 'encodeURIComponent', 'decodeURIComponent', 'setTimeout', 'clearTimeout', 'Symbol', 'RegExp']);

/**
 * The text of a handler and of everything it calls, `depth` hops deep.
 * Each unit of code is included once.
 */
export function reach(idx, cls, fn, depth = DEPTH) {
  return reachUnits(idx, cls, fn, depth).map((u) => u.text).join('\n');
}

/** The same walk, unit by unit, each with the chain of calls that reached it (for reports). */
export function reachUnits(idx, cls, fn, depth = DEPTH) {
  const seen = new Set();
  const parts = [];
  const visit = (owner, file, key, text, d, via = []) => {
    if (!text || seen.has(key)) return;
    seen.add(key);
    via = [...via, key.replace(/^.*\/dist\//, '')];
    parts.push({ key, via, text });
    if (d === 0) return;
    if (owner) {
      const deps = injected(owner);
      for (const m of text.matchAll(/this\.(\w+)\.(\w+)\(/g)) {
        const svc = deps.get(m[1]);
        if (svc && PRIMITIVES.has(svc.name)) continue;
        const f = svc && methodOf(svc, m[2]);
        if (f) visit(svc, fileOf(idx, svc), `${svc.name}.${m[2]}`, String(f), d - 1, via);
      }
      for (const m of text.matchAll(/this\.(\w+)\(/g)) {
        const f = methodOf(owner, m[1]);
        if (f) visit(owner, file, `${owner.name}.${m[1]}`, String(f), d - 1, via);
      }
    }
    const rec = file && idx.files.get(file);
    if (!rec) return;
    // A top-level function of the same file, called by its bare name.
    for (const m of text.matchAll(/(?<![\w.$])(\w+)\(/g)) {
      if (JS_WORDS.has(m[1]) || !rec.fns.has(m[1])) continue;
      visit(null, file, `${file}#${m[1]}`, rec.fns.get(m[1]), d - 1, via);
    }
    // A function another compiled file exports: `(0, mod_1.name)(`.
    for (const m of text.matchAll(/\(0,\s*(\w+)\.(\w+)\)\(/g)) {
      const target = rec.aliases.get(m[1]);
      const other = target && idx.files.get(target);
      if (other?.fns.has(m[2])) visit(null, target, `${target}#${m[2]}`, other.fns.get(m[2]), d - 1, via);
    }
  };
  visit(cls, fileOf(idx, cls), `${cls.name}.${fn.name}`, String(fn), depth);
  return parts;
}

// ── What is found in the reached text ────────────────────────────────────────

/**
 * Names of the step-up wrappers in the compiled API: a function or method
 * whose own body asserts freshness with a variable action, so the key is
 * the literal its caller passes.
 */
export function stepUpWrappers(idx) {
  const out = new Set();
  const VAR = /assertFresh\)?\([^;]*?\{\s*action\s*[,}]|stepUp\.assert\(\s*\w+\s*,\s*[a-z_]\w*\s*\)/;
  for (const { text, fns } of idx.files.values()) {
    for (const [name, body] of fns) if (VAR.test(body)) out.add(name);
    // Class methods: `  name(args) { … }` in compiled class bodies.
    for (const m of text.matchAll(/^ {4}(?:async )?(\w+)\([^)]*\)\s*\{/gm)) {
      if (m[1] === 'constructor') continue;
      if (VAR.test(blockAt(text, m.index))) out.add(m[1]);
    }
  }
  return out;
}

const STEP_UP_LITERAL = [
  /assertFresh\)?\([\s\S]{0,400}?action:\s*['"]([a-z][\w.-]*)['"]/g,
  /stepUp\.assert\(\s*\w+\s*,\s*['"]([a-z][\w.-]*)['"]/g,
  /FreshAuthNeeded\(\s*['"]([a-z][\w.-]*)['"]/g,
];

/** The step-up keys found in reached text; only catalog keys count. */
export function stepUpKeys(text, wrappers, catalog) {
  const ks = new Set();
  // A phishing-resistant check (a protected-device exception) asks under its own always-ask key.
  if (/assertFresh\)?\([^;]*?phishingResistant:\s*(?!false\b)/.test(text)) ks.add('fresh.auth.passkey');
  for (const re of STEP_UP_LITERAL) for (const m of text.matchAll(re)) ks.add(m[1]);
  if (wrappers.size) {
    // Every call site, then only the wrappers' (0.233.1): a literal pattern, no
    // regex built from names. The arguments are read in a lookahead, so a
    // wrapper called inside another call's arguments is still found.
    for (const m of text.matchAll(/(?<![\w$])(?:this\.)?(\w+)\((?=([^;]*?)\))/g)) {
      if (!wrappers.has(m[1])) continue;
      for (const k of m[2].matchAll(/['"]([a-z][\w.-]*)['"]/g)) ks.add(k[1]);
    }
  }
  return [...ks].filter((k) => catalog.has(k)).sort();
}

/** Signed approval found in reached text: `plan` (a job plan), `policy` (a patch policy). */
export function signedApprovalKinds(text) {
  const out = [];
  if (/\.createPlan\(|\bsigner\.submit(?:Retry)?\(/.test(text)) out.push('plan');
  if (/\bsigner\.submitPolicy\(/.test(text)) out.push('policy');
  return out;
}

export const SCOPE_CALLS = {
  endpoint: /\.(?:assertEndpointInScope|assertEndpointCapabilities|canReachEndpoint|canOnEndpoint)\(/,
  customer: /\.assertBusinessInScope\(/,
  user: /\.(?:assertUserInScope|assertMayManage)\(/,
  filtered: /\.(?:resolveScope|requireScope|businessWhere|endpointVisibilityWhere|endpointRestrictionWhere)\(/,
  platform: /\.(?:assertPlatformAdmin|assertPlatformPermission)\(|\bassertPlatformAdmin\)?\(|\bif \(\s*!\s*\w+\.isPlatformAdmin\s*(?:\|\|\s*\w+\.technician\s*|&&\s*!\s*\(\s*\w+\.platformPermissions[^;{}]*?)?\)\s*(?:\{\s*)?throw\b/,
  peer: /[!=]==?\s*peer\.id\b|\bpeer\.id\s*[!=]==?|(?:peerId|integrationPeer):\s*peer\.id\b/,
  owner: /[!=]==?\s*(?:a|actor|caller)\.(?:businessId|userId)\b|\b(?:a|actor|caller)\.(?:businessId|userId)\s*[!=]==?|(?:customerId|businessId|userId|ownerId|createdById):\s*(?:a|actor|caller)\.(?:businessId|userId)\b/,
};

/** The object-level scope checks found in reached text. */
export function scopeKinds(text) {
  return Object.entries(SCOPE_CALLS).filter(([, re]) => re.test(text)).map(([k]) => k);
}

// ── Declared against found ──────────────────────────────────────────────────

export const sameSet = (a, b) => a.length === b.length && [...a].sort().join() === [...b].sort().join();
/**
 * Declared vs found for one route: `RC` is the compiled common/route-controls.js,
 * `rc` the route's RouteControlFacts. Each difference is a problem unless
 * STATIC_REVIEWED accepts it; a route whose declarations are malformed is
 * left to routeControlsProblems.
 */
export function checkRouteControls(idx, wrappers, RC, cls, fn, rc) {
  const name = `${cls.name}.${fn.name}`;
  const text = reach(idx, cls, fn);
  const rev = RC.STATIC_REVIEWED[name] ?? {};
  const adjust = (ctl, found) => [...new Set([...found.filter((k) => !(rev.unreachable?.[ctl] ?? []).includes(k)), ...(rev.unseen?.[ctl] ?? [])])].sort();
  const found = {
    stepUp: adjust('stepUp', stepUpKeys(text, wrappers, RC.STEP_UP_CATALOG)),
    signedApproval: adjust('signedApproval', signedApprovalKinds(text)),
    objectScope: adjust('objectScope', [...new Set([...scopeKinds(text), ...RC.structuralKindsFor(rc.access).filter((k) => RC.CHECKED_SCOPE_KINDS.includes(k))])]),
  };
  const c = RC.routeControls(rc);
  if (!c.ok) return { problems: [], found };
  const declared = { ...c.controls, objectScope: c.controls.objectScope.filter((k) => RC.CHECKED_SCOPE_KINDS.includes(k)) };
  const out = [];
  const label = { stepUp: 'step-up', signedApproval: 'signed approval', objectScope: 'object scope' };
  for (const ctl of RC.STATIC_CONTROLS) {
    if (sameSet(declared[ctl], found[ctl])) continue;
    const more = found[ctl].filter((k) => !declared[ctl].includes(k));
    const less = declared[ctl].filter((k) => !found[ctl].includes(k));
    out.push(`${name}: declared ${label[ctl]} [${declared[ctl].join(', ')}] but the code reaches [${found[ctl].join(', ')}]${more.length ? `; undeclared: ${more.join(', ')}` : ''}${less.length ? `; declared but not found: ${less.join(', ')} (if the analysis cannot see it, review it into STATIC_REVIEWED)` : ''}`);
  }
  return { problems: out, found };
}
