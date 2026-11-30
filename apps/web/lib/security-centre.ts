/**
 * Security centre (0.105, UX P1-13; directive §21). Pure: no import, no
 * clock, no fetch. The page (`app/(app)/security/page.tsx`) reads five
 * existing routes, each on its own, and hands what came back here:
 *
 *   GET /admin/security/posture   MFA, the approval signer, signed releases, certificates
 *   GET /audit/integrity          the audit chain and its export
 *   GET /containment              portal pauses, and the signer's signed pauses
 *   GET /agent-signing/overview   signed-agent coverage
 *   GET /msa/readiness            Managed Secure Access readiness
 *
 * Nothing here decides anything the server has not decided. Rules:
 * - **Who enforces it is stated, never blurred.** A `portal` section is a
 *   protection the server applies to requests; an `endpoint` section is one a
 *   device applies to itself, and only a device running the signed agent
 *   does. The page draws the two apart.
 * - **Unknown is never OK.** A read that failed, a check the server could not
 *   decide, or a section still loading is never `ok`.
 * - **An accepted risk is not OK.** A posture finding someone accepted keeps
 *   its status and says it was accepted (§84).
 * - **Readiness is not enforcement.** MSA readiness says what could be
 *   managed; with grants off nothing is enforced, and the section says so.
 */

export type Enforcer = 'portal' | 'endpoint';
export type SectionState = 'ok' | 'attention' | 'critical' | 'info' | 'unknown' | 'checking';

export const SECTION_IDS = [
  'mfa', 'audit_chain', 'portal_pauses', 'approval_signer', 'certificates',
  'signed_agents', 'signed_releases', 'signed_pauses', 'msa_readiness',
] as const;
export type SectionId = (typeof SECTION_IDS)[number];

export interface Section {
  id: SectionId;
  title: string;
  enforcedBy: Enforcer;
  state: SectionState;
  /** What was found, in words. */
  summary: string;
  /** Supporting lines: one per check or count. */
  lines: string[];
  /** The page where it is looked at or changed. */
  link: string;
  linkLabel: string;
}

/** A read the page made: still loading, failed, or its data. */
export type Read<T> = { loading: true } | { error: true } | { data: T };

// ── Shapes, only the fields used (the server's own) ──────────────────────────

export interface PostureFinding {
  id: string; title: string; status: 'pass' | 'fail' | 'unknown' | 'info';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; evidence: string;
  acceptance?: { reason: string } | null;
}
export interface PostureIn { findings: PostureFinding[] }
export interface IntegrityIn {
  verify: { at: string | null; ok: boolean | null; checked: number; problems: unknown[] };
  export: { configured: string[]; error: string | null };
  checkpoints: { signed: boolean };
}
export interface ContainmentIn {
  active: Array<{ scope: string; businessName: string | null; kinds: string[] }>;
  signer: { configured: boolean; reachable: boolean | null; pauses: unknown[] };
}
export interface AgentsIn {
  steps: {
    computers: {
      counts: { standard: number; migrating: number; signed: number; held: number; not_eligible: number };
      signedOnBuild: number;
    };
  };
}
export interface MsaIn {
  counts: Record<string, number>;
  states: Array<{ state: string; label: string }>;
  total: number;
  truncated: boolean;
  managedControls: boolean;
}

export interface CentreInputs {
  posture: Read<PostureIn>;
  integrity: Read<IntegrityIn>;
  containment: Read<ContainmentIn>;
  agents: Read<AgentsIn>;
  msa: Read<MsaIn>;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const RANK: Record<SectionState, number> = { critical: 5, attention: 4, unknown: 3, checking: 2, info: 1, ok: 0 };
const worst = (a: SectionState, b: SectionState): SectionState => (RANK[b] > RANK[a] ? b : a);

/** What a failed or loading read makes of a section. */
function notRead(r: Read<unknown>): { state: SectionState; summary: string } | null {
  if ('loading' in r) return { state: 'checking', summary: 'Checking…' };
  if ('error' in r) return { state: 'unknown', summary: 'Could not be read just now. This is not a pass.' };
  return null;
}

/** A posture finding's own state. Unknown stays unknown; an accepted failure stays a failure. */
function findingState(f: PostureFinding): SectionState {
  if (f.status === 'pass') return 'ok';
  if (f.status === 'info') return 'info';
  if (f.status === 'unknown') return 'unknown';
  return f.severity === 'critical' || f.severity === 'high' ? 'critical' : 'attention';
}
function findingLine(f: PostureFinding): string {
  const word = f.status === 'pass' ? 'Passes' : f.status === 'fail' ? 'Fails' : f.status === 'unknown' ? 'Unknown' : 'Note';
  return `${f.title}: ${word}. ${f.evidence}${f.acceptance ? ` Accepted risk: ${f.acceptance.reason}` : ''}`;
}

/** A section built from posture findings matched by id. */
function fromPosture(
  base: Omit<Section, 'state' | 'summary' | 'lines'>, posture: Read<PostureIn>, match: (id: string) => boolean,
  words: { ok: string; none: string },
): Section {
  const n = notRead(posture);
  if (n) return { ...base, ...n, lines: [] };
  const found = (posture as { data: PostureIn }).data.findings.filter((f) => match(f.id));
  if (!found.length) return { ...base, state: 'unknown', summary: words.none, lines: [] };
  let state: SectionState = 'ok';
  for (const f of found) state = worst(state, findingState(f));
  const failing = found.filter((f) => f.status === 'fail').length;
  const unknown = found.filter((f) => f.status === 'unknown').length;
  const accepted = found.filter((f) => f.acceptance).length;
  const summary = state === 'ok' ? words.ok
    : state === 'info' ? found.map((f) => f.evidence).join(' ')
    : [failing && `${plural(failing, 'check')} failing`, unknown && `${plural(unknown, 'check')} unknown`, accepted && `${accepted} accepted as a risk`].filter(Boolean).join(', ') + '.';
  return { ...base, state, summary, lines: found.map(findingLine) };
}

export function securityCentre(i: CentreInputs): Section[] {
  const out: Section[] = [];

  // ── Enforced by the portal ────────────────────────────────────────────────
  out.push(fromPosture(
    { id: 'mfa', title: 'Sign-in protection (MFA)', enforcedBy: 'portal', link: '/users', linkLabel: 'Users' },
    i.posture, (id) => id === 'portal.mfa.admins' || id === 'portal.mfa.users' || id === 'portal.admins' || id === 'portal.lockout',
    { ok: 'Every Platform Admin and account checked has MFA, and sign-in locks after repeated failures.', none: 'The server reported no sign-in checks.' },
  ));

  {
    const base = { id: 'audit_chain' as const, title: 'Audit log integrity', enforcedBy: 'portal' as const, link: '/settings/security/containment', linkLabel: 'Audit integrity' };
    const n = notRead(i.integrity);
    if (n) out.push({ ...base, ...n, lines: [] });
    else {
      const d = (i.integrity as { data: IntegrityIn }).data;
      const lines: string[] = [];
      let state: SectionState;
      let summary: string;
      if (d.verify.ok === null) { state = 'unknown'; summary = 'The chain has not been verified in this database yet.'; }
      else if (d.verify.ok) { state = 'ok'; summary = `${plural(d.verify.checked, 'sealed entry', 'sealed entries')} verified.`; }
      else { state = 'critical'; summary = `Verification found ${plural(d.verify.problems.length, 'problem')}.`; }
      lines.push(d.verify.at ? `Last verified ${d.verify.at}.` : 'Never verified.');
      if (!d.export.configured.length) { state = worst(state, 'attention'); lines.push('Entries are not exported off this host, so a copy elsewhere cannot be compared.'); }
      else if (d.export.error) { state = worst(state, 'attention'); lines.push(`The off-host export is failing: ${d.export.error}`); }
      else lines.push(`Exported off the host (${d.export.configured.join(', ')}).`);
      lines.push(d.checkpoints.signed ? 'Checkpoints are signed.' : 'Checkpoints are not signed.');
      out.push({ ...base, state, summary, lines });
    }
  }

  {
    const base = { id: 'portal_pauses' as const, title: 'Containment pauses (portal)', enforcedBy: 'portal' as const, link: '/settings/security/containment', linkLabel: 'Containment' };
    const n = notRead(i.containment);
    if (n) out.push({ ...base, ...n, lines: [] });
    else {
      const a = (i.containment as { data: ContainmentIn }).data.active;
      out.push({
        ...base,
        // A pause is a protection someone turned on, not a fault; it is drawn as needing attention so it is not forgotten.
        state: a.length ? 'attention' : 'ok',
        summary: a.length ? `${plural(a.length, 'pause')} in force: the portal refuses what ${a.length === 1 ? 'it names' : 'they name'}.` : 'No pause in force.',
        lines: a.map((p) => `${p.scope === 'global' ? 'Every customer' : p.businessName ?? 'A customer'}: ${p.kinds.join(', ')}.`),
      });
    }
  }

  out.push(fromPosture(
    { id: 'approval_signer', title: 'Approval signer', enforcedBy: 'portal', link: '/admin/security', linkLabel: 'Server security' },
    i.posture, (id) => id === 'portal.approval_signer',
    { ok: 'The approval signer answers. Approved actions are signed off this server.', none: 'The server did not report on the approval signer.' },
  ));

  out.push(fromPosture(
    { id: 'certificates', title: 'Certificates and HTTPS', enforcedBy: 'portal', link: '/admin/security', linkLabel: 'Server security' },
    i.posture, (id) => id.startsWith('web.tls.') || id === 'web.public_https' || id === 'web.http_redirect',
    { ok: 'Every certificate checked is valid and the public address is HTTPS.', none: 'No certificate was checked.' },
  ));

  // ── Enforced by devices ───────────────────────────────────────────────────
  {
    const base = { id: 'signed_agents' as const, title: 'Signed agent coverage', enforcedBy: 'endpoint' as const, link: '/endpoints/full-agent', linkLabel: 'Full agent' };
    const n = notRead(i.agents);
    if (n) out.push({ ...base, ...n, lines: [] });
    else {
      const c = (i.agents as { data: AgentsIn }).data.steps.computers;
      const k = c.counts;
      const eligible = k.signed + k.standard + k.migrating + k.held;
      const lines = [
        `${k.signed} of ${plural(eligible, 'Windows device')} run the signed agent${k.signed ? ` (${c.signedOnBuild} on the published build)` : ''}.`,
        ...(k.migrating ? [`${k.migrating} moving to it now.`] : []),
        ...(k.held ? [`${k.held} held back (offline, opted out, paused or outside a window).`] : []),
        ...(k.not_eligible ? [`${plural(k.not_eligible, 'device')} with no signed agent for their system (Linux, macOS); they only report.`] : []),
        'Only a signed agent checks signed plans, signed pauses and revocations itself.',
      ];
      out.push({
        ...base,
        state: eligible === 0 ? 'info' : k.signed === eligible ? 'ok' : 'attention',
        summary: eligible === 0 ? 'No Windows device to cover.' : k.signed === eligible ? 'Every Windows device runs the signed agent.' : `${eligible - k.signed} of ${eligible} Windows devices do not run the signed agent yet.`,
        lines,
      });
    }
  }

  out.push(fromPosture(
    { id: 'signed_releases', title: 'Signed agent releases', enforcedBy: 'endpoint', link: '/settings/security/update-signing', linkLabel: 'Update signing' },
    i.posture, (id) => id === 'portal.signed_releases',
    { ok: 'Signed release metadata is published and valid; agents verify every update against it.', none: 'The server did not report on signed releases.' },
  ));

  {
    const base = { id: 'signed_pauses' as const, title: 'Signed pauses (on the agent)', enforcedBy: 'endpoint' as const, link: '/settings/security/containment', linkLabel: 'Containment' };
    const n = notRead(i.containment);
    if (n) out.push({ ...base, ...n, lines: [] });
    else {
      const s = (i.containment as { data: ContainmentIn }).data.signer;
      if (!s.configured) out.push({ ...base, state: 'info', summary: 'No approval signer is configured, so there are no signed pauses for agents to check.', lines: [] });
      else if (s.reachable !== true) out.push({ ...base, state: 'unknown', summary: 'The approval signer did not answer, so its signed pauses are not known.', lines: [] });
      else out.push({
        ...base,
        state: s.pauses.length ? 'attention' : 'ok',
        summary: s.pauses.length ? `${plural(s.pauses.length, 'signed pause')} in force: signed agents refuse what ${s.pauses.length === 1 ? 'it names' : 'they name'}, even if the portal were wrong.` : 'No signed pause in force.',
        lines: ['A signed pause is checked by the agent itself, before it runs anything.'],
      });
    }
  }

  {
    const base = { id: 'msa_readiness' as const, title: 'Managed Secure Access readiness', enforcedBy: 'endpoint' as const, link: '/endpoints/remote-readiness', linkLabel: 'Remote readiness' };
    const n = notRead(i.msa);
    if (n) out.push({ ...base, ...n, lines: [] });
    else {
      const m = (i.msa as { data: MsaIn }).data;
      const lines = m.states.map((s) => `${s.label}: ${m.counts[s.state] ?? 0}`);
      if (m.truncated) lines.push(`Only the first ${m.total} devices were counted.`);
      lines.push(m.managedControls
        ? 'Grants are on: only a device in the managed state has its RustDesk permissions enforced by the agent.'
        : 'Readiness only. Managed Secure Access grants are off on this server, so nothing is enforced on any device yet.');
      out.push({
        ...base,
        // Readiness is information, never a pass: no device is protected by it unless grants are on.
        state: 'info',
        summary: m.total === 0 ? 'No device has reported.' : `${plural(m.total, 'device')} checked.`,
        lines,
      });
    }
  }

  return out;
}

export function centreSummary(sections: readonly Section[]): { critical: number; attention: number; unknown: number; ok: number; checking: boolean } {
  return {
    critical: sections.filter((s) => s.state === 'critical').length,
    attention: sections.filter((s) => s.state === 'attention').length,
    unknown: sections.filter((s) => s.state === 'unknown').length,
    ok: sections.filter((s) => s.state === 'ok').length,
    checking: sections.some((s) => s.state === 'checking'),
  };
}
