/**
 * Guided setup, presented (0.96, UX P1-10a; directive §18). Pure: no import,
 * no clock, no request. The server judges every step (`GET /setup/status`,
 * apps/api/src/setup/setup-steps.ts); this file only words the states and
 * picks which steps a track shows and where to resume.
 */

export type SetupState = 'done' | 'partial' | 'attention' | 'todo' | 'skipped' | 'unknown' | 'manual';
export type SetupTrack = 'basic' | 'advanced';

export interface SetupFact { label: string; value: string }
export interface SetupStepView {
  id: string; title: string; track: SetupTrack; optional: boolean; unlocks: string; link: string; linkLabel: string;
  state: SetupState; summary: string; facts: SetupFact[]; fix?: string; skipped: boolean;
  /** 0.97: a check the step's own page offers, run in place. */
  check?: SetupCheck; checkInput?: string;
}

export type SetupCheck = 'address' | 'email' | 'ai';

/**
 * Each in-place check is the step page's own route, unchanged: the same rate
 * limit, the same audit, no setting written. The wizard adds no route.
 */
export const CHECKS: Record<SetupCheck, { label: string; route: string; means: string }> = {
  address: { label: 'Check this address', route: '/admin/public-address/check', means: 'Asks the address for a one-time code this server just made, so it proves the address reaches this server.' },
  email: { label: 'Send a test email', route: '/email/settings/test', means: 'Sends a test to your own account address through the saved relay, as the email settings page does.' },
  ai: { label: 'Test the provider', route: '/ai/settings/test', means: 'Sends the fixed test prompt to the saved provider, as the AI settings page does.' },
};

/** One line from a check's answer. Unknown shapes say so rather than guess. */
export function checkResultText(check: SetupCheck, data: unknown): { ok: boolean; text: string } {
  const d = (data ?? {}) as Record<string, unknown>;
  if (check === 'address') {
    const ok = d.reachable === true && d.sameServer === true;
    return { ok, text: typeof d.detail === 'string' ? d.detail : ok ? 'This address reaches this server.' : 'The address did not answer as this server.' };
  }
  const ok = d.ok === true;
  const status = typeof d.status === 'string' ? d.status : 'no answer';
  if (check === 'email') return { ok, text: ok ? `Sent to ${typeof d.to === 'string' ? d.to : 'your address'}.` : `Not sent (${status}).` };
  return { ok, text: ok ? 'The provider answered.' : `The provider did not answer (${status}).` };
}
export interface SetupStatus { steps: SetupStepView[]; summary: { complete: boolean; requiredLeft: number; optionalLeft: number; next: string | null } }

/** Every state the server can answer, in words. Nothing here says "done" for a state that is not. */
export const STATE_LABEL: Record<SetupState, { label: string; variant: 'success' | 'secondary' | 'destructive' | 'outline'; means: string }> = {
  done: { label: 'Done', variant: 'success', means: 'The server read a fact that says this is set up.' },
  partial: { label: 'Partly checked', variant: 'secondary', means: 'Set up as far as Rem0te can check; the summary says what it could not.' },
  attention: { label: 'Needs attention', variant: 'destructive', means: 'Set up, but something about it is wrong.' },
  todo: { label: 'To do', variant: 'outline', means: 'Not set up yet.' },
  skipped: { label: 'Skipped', variant: 'secondary', means: 'You chose to skip this optional step. It can be brought back.' },
  unknown: { label: 'Unknown', variant: 'outline', means: 'The server could not read this. Unknown is never done.' },
  manual: { label: 'Check by hand', variant: 'secondary', means: 'Only an operator on the server can check this.' },
};

/** States the wizard treats as finished. The same list as the API's `FINISHED`. */
export const FINISHED_STATES: readonly SetupState[] = ['done', 'partial', 'skipped', 'manual'];

export const TRACKS: { id: SetupTrack; label: string; means: string }[] = [
  { id: 'basic', label: 'Remote support', means: 'What a remote-support install needs: the server, RustDesk, an administrator with MFA, a customer and a health check.' },
  { id: 'advanced', label: 'Remote support and RMM', means: 'Everything: approved actions, signed agent updates, technicians, monitoring, and the optional PSA and AI.' },
];

/** The steps a track shows, in the server's order. The advanced track shows every step. */
export function stepsFor(steps: SetupStepView[], track: SetupTrack): SetupStepView[] {
  return track === 'advanced' ? steps : steps.filter((s) => s.track === 'basic');
}

/** Where to open: the step named in the address if the track shows it, else the first unfinished one, else the first. */
export function resumeAt(steps: SetupStepView[], requested: string | null): string | null {
  if (requested && steps.some((s) => s.id === requested)) return requested;
  return (steps.find((s) => !FINISHED_STATES.includes(s.state)) ?? steps[0])?.id ?? null;
}

export function progress(steps: SetupStepView[]) {
  const finished = steps.filter((s) => FINISHED_STATES.includes(s.state)).length;
  const requiredLeft = steps.filter((s) => !s.optional && !FINISHED_STATES.includes(s.state)).length;
  return { finished, total: steps.length, requiredLeft, complete: requiredLeft === 0 };
}
