/**
 * The static half of the API-key route inventory (0.161, §152). Pure: it
 * reads only the source text it is handed.
 *
 * For a controller's source, every route handler (a method carrying @Get,
 * @Post, @Put, @Patch, @Delete or @All) must carry a non-empty
 * @RequireScopes('…') or @IdentityOnly(…), and only the handlers named in
 * `identityOnly` may carry the second. The runtime half is
 * apps/api/src/apikeys/route-inventory.ts, over Nest's controller table.
 */
const VERB = /@(Get|Post|Put|Patch|Delete|All)\(/;

/** Every route handler in the source: its name and the decorator lines directly above it. */
export function routeHandlers(source) {
  const lines = source.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^  (?:async\s+)?([A-Za-z_]\w*)\s*\(/);
    if (!m || m[1] === 'constructor') continue;
    const block = [];
    for (let j = i - 1; j >= 0; j--) {
      const l = lines[j];
      if (/^\s+@/.test(l)) { block.unshift(l.trim()); continue; }
      if (/^\s*\/\//.test(l)) continue;
      break;
    }
    if (block.some((l) => VERB.test(l))) out.push({ handler: m[1], decorators: block });
  }
  return out;
}

/** Problems with one controller's source; `identityOnly` is the reviewed list of handler names. */
export function staticRouteProblems(source, controller, identityOnly) {
  const out = [];
  const handlers = routeHandlers(source);
  if (!handlers.length) out.push(`${controller}: no route handlers found (the parser and the source disagree)`);
  for (const h of handlers) {
    const scopes = h.decorators.find((l) => l.startsWith('@RequireScopes('));
    const identity = h.decorators.find((l) => l.startsWith('@IdentityOnly('));
    const name = `${controller}.${h.handler}`;
    if (scopes && identity) out.push(`${name} declares both scopes and identity-only`);
    else if (identity) {
      if (!identityOnly.includes(h.handler)) out.push(`${name} is @IdentityOnly but not on the reviewed list`);
      if (!/^@IdentityOnly\('.{10,}'\)$/.test(identity)) out.push(`${name}: @IdentityOnly needs its reason`);
    } else if (!scopes) out.push(`${name} declares no scope and is not identity-only`);
    else if (!/^@RequireScopes\('[a-z:]+'(, '[a-z:]+')*\)$/.test(scopes)) out.push(`${name}: @RequireScopes must name at least one scope literally`);
  }
  return out;
}
