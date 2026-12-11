/**
 * What an API key may give a person it invites (0.161, §152; the owner's
 * decision of 2026-12-09). Pure: no import, no clock.
 *
 * Omitted: the Business User defaults. Given: every entry must be one of the
 * defaults; anything else (an unknown string included) refuses the whole
 * request, never trimmed, so an integration learns it asked for too much.
 */
export function apiKeyInviteCapabilities(
  requested: unknown,
  defaults: readonly string[],
): { ok: true; capabilities: string[] } | { ok: false; refused: string[] } {
  if (requested === undefined || requested === null) return { ok: true, capabilities: [...defaults] };
  if (!Array.isArray(requested)) return { ok: false, refused: ['(not a list)'] };
  const refused = requested.filter((c) => typeof c !== 'string' || !defaults.includes(c)).map(String);
  if (refused.length) return { ok: false, refused: [...new Set(refused)] };
  return { ok: true, capabilities: defaults.filter((d) => requested.includes(d)) };
}
