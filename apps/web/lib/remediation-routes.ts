/**
 * Ways to fix a remediation request (0.153, sec.remediation-request-act,
 * §145; docs/PUBLIC-API.md). A PSA asked, through the public API, for one
 * failing finding to be fixed (0.149, §141). **A peer requests and records;
 * Rem0te authorizes, approves and executes**: this module only names the
 * flows that already exist and where they start, so the request's card can
 * link to them. It never plans, signs, approves or runs anything, and the
 * flows it links to ask for every approval, signature, fresh confirmation
 * and containment check they always ask for.
 *
 * A link is pre-filled only where its page already reads that prefill: the
 * device page's `?tab=` (and the Patches tab), and the new schedule page's
 * `?business=`. Nothing else is carried.
 *
 * Pure: no imports, no clock, no window, no storage, no network.
 */

export type FixRouteKind = 'updates' | 'script' | 'schedule' | 'policy';

export interface FixRoute {
  kind: FixRouteKind;
  label: string;
  /** What the flow does and what it still asks for, in words. */
  description: string;
  /** A console path, built only from ids that passed ID_RE. */
  href: string;
}

/** What the person may open: the server is still the authority on every page. */
export interface FixRouteAccess {
  /** View devices: the device page, scripts and schedules. */
  computersView: boolean;
  /** View security: the security policies page. */
  securityView: boolean;
}

/** A record id, as the API's routes take one. */
export const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** A control id from the catalog's three platforms (controls.ts). */
export const CONTROL_RE = /^(win|mac|linux)\.[a-z0-9_]+(\.[a-z0-9_]+){0,4}$/;

/**
 * Controls Windows Update fixes: the definition updates are an update
 * classification the Patches tab already offers (Definition Updates, §15).
 */
export const UPDATE_FIXED = ['win.defender.signatures'] as const;

/** The platform a control is for, from its id; null for anything else. */
export function platformOf(controlId: string): 'windows' | 'macos' | 'linux' | null {
  if (!CONTROL_RE.test(controlId)) return null;
  return controlId.startsWith('win.') ? 'windows' : controlId.startsWith('mac.') ? 'macos' : 'linux';
}

/**
 * The flows that can fix one request's control on its device, in the order
 * the card shows them. Nothing is drawn for a control or id of the wrong
 * shape, or for a flow the person cannot open.
 */
export function fixRoutes(req: { deviceId: string; customerId: string | null; controlId: string }, access: FixRouteAccess): FixRoute[] {
  const platform = platformOf(req.controlId);
  if (!platform || !ID_RE.test(req.deviceId)) return [];
  const device = encodeURIComponent(req.deviceId);
  const out: FixRoute[] = [];
  if (platform === 'windows' && access.computersView) {
    if ((UPDATE_FIXED as readonly string[]).includes(req.controlId)) {
      out.push({
        kind: 'updates', label: 'Install definition updates',
        description: 'The device’s Patches tab: pick the Definition Updates and install them as a one-device deployment. It is approved and signed as every install is.',
        href: `/endpoints/${device}?tab=patches`,
      });
    }
    out.push({
      kind: 'script', label: 'Run an approved script',
      description: 'Automation → Scripts: an approved version from the library, run on this device from its Run panel, approved and signed as every run is.',
      href: '/automation/scripts',
    });
    if (req.customerId && ID_RE.test(req.customerId)) {
      out.push({
        kind: 'schedule', label: 'Schedule a script for this customer',
        description: 'A new automation schedule, started for this device’s customer. Two approvers (or direct mode) and a fresh confirmation, as for any schedule.',
        href: `/automation/schedules/new?business=${encodeURIComponent(req.customerId)}`,
      });
    }
  }
  if (access.securityView) {
    out.push({
      kind: 'policy', label: 'Require it in a security policy',
      description: 'Security policies report whether devices meet a setting. A policy changes nothing on a device.',
      href: '/security/compliance/policies',
    });
  }
  return out;
}

/** Why there may be nothing to run from Rem0te for this platform, in words; null for Windows. */
export function platformNote(controlId: string): string | null {
  const p = platformOf(controlId);
  if (p === 'macos' || p === 'linux') return `The ${p === 'macos' ? 'macOS' : 'Linux'} agent only reads: fix this on the device itself or through the tool that manages it. The request closes when the finding next reads a pass.`;
  return null;
}
