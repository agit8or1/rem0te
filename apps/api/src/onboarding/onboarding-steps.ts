/**
 * Customer onboarding checklist (0.104, UX P1-11; directive §19). Pure: no
 * import, no clock, no I/O. Customer → site → groups → a way in → first
 * device → first inventory, each judged from facts the server already holds
 * (`OnboardingService` gathers them with counts, scoped to the one customer).
 *
 * The checklist writes no setting. Each step names the existing page that
 * does the work, and that page keeps its own checks, step-ups and audit. The
 * only thing stored is per customer: which optional steps were skipped and
 * whether the checklist was put away (`Customer.onboardingSkipped`,
 * `onboardingDismissedAt`; 0109's CHECK names `OPTIONAL_ONBOARDING_STEPS`).
 * Reset clears both.
 *
 * Rules:
 * - **Done only from a fact.** A count the server read says so. What the
 *   reader may not see (devices without `computers:view`) is `unknown`, never
 *   done and never to do.
 * - **Skipping is for optional steps.** A skipped step that is in fact done
 *   shows as done.
 * - **Waiting is not done.** A device that joined but has not reported an
 *   inventory leaves the last step `waiting`.
 */

export const ONBOARDING_STEP_IDS = ['customer', 'site', 'groups', 'way_in', 'first_device', 'first_inventory'] as const;
export type OnboardingStepId = (typeof ONBOARDING_STEP_IDS)[number];

/** The steps that may be skipped, in catalog order. 0109's CHECK names exactly these. */
export const OPTIONAL_ONBOARDING_STEPS = ['site', 'groups'] as const;
export type OptionalOnboardingStep = (typeof OPTIONAL_ONBOARDING_STEPS)[number];

export type OnboardingState = 'done' | 'todo' | 'waiting' | 'skipped' | 'unknown';

export interface OnboardingFacts {
  /** Active sites of this customer. */
  sites: number;
  /** Device groups of this customer, static or rule. */
  groups: number;
  /** Deployment keys ever made for this customer (any state: a used, expired or revoked key still did its job). */
  deploymentKeys: number;
  /** Deployment keys that can still be used now (not revoked, unexpired, uses left). */
  usableKeys: number;
  /** Devices in this customer, not archived. Null when the reader may not see devices. */
  devices: number | null;
  /** Of those, devices with a completed inventory pass. Null as above. */
  inventoried: number | null;
  skipped: readonly string[];
}

export interface OnboardingStep {
  id: OnboardingStepId;
  title: string;
  optional: boolean;
  state: OnboardingState;
  /** One sentence: what was found, in words. */
  detail: string;
  /** Why this step matters. */
  why: string;
  /** Where the work is done; a console path, `{id}` is the customer. */
  link: string;
  linkLabel: string;
  /** The link works only for a Platform Admin (deployment keys). */
  adminOnly?: boolean;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function isOptionalOnboardingStep(s: string): s is OptionalOnboardingStep {
  return (OPTIONAL_ONBOARDING_STEPS as readonly string[]).includes(s);
}

export function onboardingSteps(f: OnboardingFacts): OnboardingStep[] {
  const skipped = (id: OptionalOnboardingStep) => f.skipped.includes(id);
  const steps: OnboardingStep[] = [];

  steps.push({
    id: 'customer', title: 'Customer created', optional: false, state: 'done',
    detail: 'This customer exists.', why: 'Everything below belongs to it and stays separate from other customers.',
    link: '/businesses/{id}', linkLabel: 'Details',
  });

  steps.push({
    id: 'site', title: 'Add a site', optional: true,
    state: f.sites > 0 ? 'done' : skipped('site') ? 'skipped' : 'todo',
    detail: f.sites > 0 ? `${plural(f.sites, 'site')}.` : skipped('site') ? 'Skipped: this customer works from one place.' : 'No site yet.',
    why: 'Sites place devices by location, for outages, maintenance windows and policies.',
    link: '/businesses/{id}?tab=sites', linkLabel: 'Sites',
  });

  steps.push({
    id: 'groups', title: 'Group devices', optional: true,
    state: f.groups > 0 ? 'done' : skipped('groups') ? 'skipped' : 'todo',
    detail: f.groups > 0 ? `${plural(f.groups, 'device group')}.` : skipped('groups') ? 'Skipped.' : 'No device group yet.',
    why: 'Groups target monitors, update policies and restart windows at more than one device.',
    link: '/endpoints?businessId={id}', linkLabel: 'Devices → Save filters as a rule group',
  });

  // A way in: a deployment key for this customer, or devices already joined another way.
  const wayIn: OnboardingStep = {
    id: 'way_in', title: 'Create a deployment key', optional: false, state: 'todo',
    detail: 'No deployment key yet.',
    why: 'A deployment key places every device installed with it in this customer, so nobody assigns devices by hand.',
    link: '/admin/deploy', linkLabel: 'Deploy devices', adminOnly: true,
  };
  if (f.deploymentKeys > 0) {
    wayIn.state = 'done';
    wayIn.detail = f.usableKeys > 0
      ? `${plural(f.deploymentKeys, 'deployment key')}, ${f.usableKeys} still usable.`
      : `${plural(f.deploymentKeys, 'deployment key')}, none usable now (used up, expired or revoked).`;
  } else if (f.devices !== null && f.devices > 0) {
    wayIn.state = 'done';
    wayIn.detail = 'No deployment key, but devices joined another way (an installer or adoption).';
  } else if (f.devices === null) {
    wayIn.state = 'unknown';
    wayIn.detail = 'No deployment key, and devices are not visible to you.';
  }
  steps.push(wayIn);

  steps.push(f.devices === null
    ? { id: 'first_device', title: 'First device joins', optional: false, state: 'unknown', detail: 'Devices are not visible to you.', why: 'Remote support, monitoring and patching all start from an enrolled device.', link: '/businesses/{id}?tab=downloads', linkLabel: 'Downloads' }
    : {
      id: 'first_device', title: 'First device joins', optional: false,
      state: f.devices > 0 ? 'done' : 'todo',
      detail: f.devices > 0 ? `${plural(f.devices, 'device')}.` : 'No device has joined yet.',
      why: 'Remote support, monitoring and patching all start from an enrolled device.',
      link: '/businesses/{id}?tab=downloads', linkLabel: 'Downloads',
    });

  let inv: OnboardingStep;
  if (f.devices === null || f.inventoried === null) {
    inv = { id: 'first_inventory', title: 'First inventory', optional: false, state: 'unknown', detail: 'Devices are not visible to you.', why: '', link: '', linkLabel: '' };
  } else if (f.inventoried > 0) {
    inv = { id: 'first_inventory', title: 'First inventory', optional: false, state: 'done', detail: `${f.inventoried} of ${plural(f.devices, 'device')} reported an inventory.`, why: '', link: '', linkLabel: '' };
  } else if (f.devices > 0) {
    inv = { id: 'first_inventory', title: 'First inventory', optional: false, state: 'waiting', detail: `${plural(f.devices, 'device')} joined; none has reported an inventory yet. The first pass usually lands within minutes of enrolment.`, why: '', link: '', linkLabel: '' };
  } else {
    inv = { id: 'first_inventory', title: 'First inventory', optional: false, state: 'todo', detail: 'Waits for the first device.', why: '', link: '', linkLabel: '' };
  }
  inv.why = 'Hardware, software and update facts come from the inventory; until then a device is a name and an address.';
  inv.link = '/endpoints?businessId={id}';
  inv.linkLabel = 'Devices';
  steps.push(inv);

  return steps;
}

export interface OnboardingSummary {
  done: number;
  total: number;
  /** Every step done or skipped. */
  complete: boolean;
  /** What is left that nobody can see (unknown) keeps it incomplete. */
  next: OnboardingStepId | null;
}

export function onboardingSummary(steps: readonly OnboardingStep[]): OnboardingSummary {
  const finished = (s: OnboardingStep) => s.state === 'done' || s.state === 'skipped';
  return {
    done: steps.filter((s) => s.state === 'done').length,
    total: steps.filter((s) => s.state !== 'skipped').length,
    complete: steps.every(finished),
    next: steps.find((s) => !finished(s))?.id ?? null,
  };
}
