/**
 * Words and tones for the Linux update inventory (0.258, §260). Pure: no
 * import at run time, so apps/web/scripts/unit-linux-updates-web.mjs tests
 * exactly what the console draws. Unknown is always said in words, never
 * shown as "no" or as clean.
 */

export type DecisionState = 'not_managed' | 'held_on_device' | 'excluded' | 'denied' | 'deferred' | 'approved' | 'requested' | 'auto_approved' | 'waiting' | 'needs_approval';
export type ToneName = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export const DECISION_LABEL: Record<DecisionState, { tone: ToneName; label: string }> = {
  not_managed: { tone: 'unknown', label: 'Not managed' },
  held_on_device: { tone: 'neutral', label: 'Held on the device' },
  excluded: { tone: 'neutral', label: 'Excluded' },
  denied: { tone: 'critical', label: 'Denied' },
  deferred: { tone: 'pending', label: 'Deferred' },
  approved: { tone: 'success', label: 'Approved' },
  requested: { tone: 'pending', label: 'Pending approval' },
  auto_approved: { tone: 'success', label: 'Approved by rule' },
  waiting: { tone: 'info', label: 'Waiting for its rule' },
  needs_approval: { tone: 'warning', label: 'Needs approval' },
};

export function decisionLabel(state: string): { tone: ToneName; label: string } {
  return (DECISION_LABEL as Record<string, { tone: ToneName; label: string }>)[state] ?? { tone: 'unknown', label: 'Not known' };
}

/** A yes / no / unknown fact in words: null is never "no". */
export function triState(v: boolean | null | undefined, yes: string, no: string, unknown = 'Not known'): string {
  return v === true ? yes : v === false ? no : unknown;
}

export function securityWords(security: boolean | null, severity: string | null): string {
  if (security === null) return 'Security not known';
  if (!security) return 'Not a security update';
  return severity ? `Security, ${severity}` : 'Security, severity not known';
}

export const COVERAGE_WORDS: Record<string, string> = {
  full: 'The package manager reports security metadata for every update.',
  partial: 'The package manager reports security metadata for some updates only: the rest are "security not known".',
  none: 'The package manager reports no security metadata: no update is known to be a security update.',
};

export function coverageWords(c: string | null | undefined): string {
  return (c && COVERAGE_WORDS[c]) || 'Whether updates are security updates is not known for this device.';
}

export function complianceLabel(state: string | null | undefined): { tone: ToneName; label: string } {
  if (state === 'compliant') return { tone: 'success', label: 'Compliant' };
  if (state === 'not_compliant') return { tone: 'critical', label: 'Not compliant' };
  return { tone: 'unknown', label: 'Unknown: not compliant' };
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return 'size not known';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(1)} GB`;
}

/** Why a set of selected updates cannot be approved together, or null. Kernel updates are approved on their own. */
export function kernelMix(kernels: readonly boolean[]): string | null {
  if (!kernels.length) return null;
  const k = kernels.filter(Boolean).length;
  if (k && k !== kernels.length) return 'Kernel updates are approved on their own: select only kernel updates, or none.';
  return null;
}
