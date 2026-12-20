// 0.237 (§233, pm.os-servicing-visible): a computer whose Windows build no
// longer receives security updates is offered none by Windows Update, so a
// patch policy finds "nothing to install" there every window and reads as
// healthy. This says why, from the same end-of-servicing table Diagnostics
// uses (diagnostics-catalog/interpret.ts, OS_SUPPORT). No network lookup and
// no new data: the inventory's caption and build number.
import { osSupport } from '../diagnostics-catalog/interpret';

export interface ServicingInput {
  endpointId: string;
  hostname: string;
  osCaption: string | null;
  osBuild: string | null;
  inventoryAt: Date | null;
}

export interface ServicingEnded {
  endpointId: string;
  hostname: string;
  endsOn: string;
  detail: string;
}

/** The computers among `rows` whose Windows build stopped receiving security updates before `now`. */
export function servicingEnded(rows: readonly ServicingInput[], now: number): ServicingEnded[] {
  const out: ServicingEnded[] = [];
  for (const r of rows) {
    const s = osSupport(r.osCaption, r.osBuild, r.inventoryAt ? r.inventoryAt.toISOString() : null, now);
    if (s.state === 'critical' && s.endsOn) out.push({ endpointId: r.endpointId, hostname: r.hostname, endsOn: s.endsOn, detail: s.detail });
  }
  return out.sort((a, b) => a.hostname.localeCompare(b.hostname));
}

/**
 * The sentence added to "nothing to install" when some of those computers run
 * Windows that is out of servicing; empty when none does. It names each one
 * and what would fix it, because nothing a policy can do installs an update
 * Windows Update no longer offers.
 */
export function servicingSentence(ended: readonly ServicingEnded[], of: number): string {
  if (!ended.length) return '';
  const who = ended.map((e) => `${e.hostname} (${e.detail.replace(/\.$/, '')})`).join('; ');
  const n = ended.length === of ? (of === 1 ? 'It runs' : `All ${of} run`) : `${ended.length} of them run`;
  return ` ${n} Windows that no longer receives security updates, so Windows Update offers ${ended.length === 1 ? 'it' : 'them'} none: ${who}. Upgrade to a supported Windows release, or enrol in Extended Security Updates where Microsoft offers them.`;
}
