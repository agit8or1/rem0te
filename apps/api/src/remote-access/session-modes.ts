/**
 * What each way of connecting actually enforces (0.162, §153). One table,
 * shared by the API and the console: apps/web/lib/session-modes.ts is a
 * byte-identical copy, checked by unit-remote-access.mjs and §153.
 *
 * Pure: no imports, no clock. It decides nothing at a route; it is the words
 * a page shows, and connectModeFor says which row a Connect on one device
 * takes from facts the server already holds.
 *
 * The short version, which every row below must agree with:
 *   - Legacy (the permanent password, or no password) blocks NEW sessions
 *     only partly. Revoking access stops new Connects through Rem0te at once;
 *     a password someone already has keeps working in RustDesk until a
 *     rotation is acknowledged by the device (0.194: rotate after use stages
 *     one automatically, where the remote access policy turns it on).
 *     Revoking or rotating ends no open session. The one thing that does is
 *     Unlock remote desktop (0.192): an approved action that restarts
 *     RustDesk on the device and so ends EVERY session there, once the agent
 *     runs it; it cannot end one session, and nothing happens while the
 *     device is offline.
 *   - Managed Secure Access ends a live session once the agent polls (it is
 *     online); offline, the session ends at the grant's time limit.
 */

export const SESSION_MODES = ['legacy_password', 'legacy_no_password', 'msa_one_time'] as const;
export type SessionMode = (typeof SESSION_MODES)[number];

export const ENFORCEMENT_COLUMNS = ['consent', 'viewOnly', 'endCurrent', 'blockNew'] as const;
export type EnforcementColumn = (typeof ENFORCEMENT_COLUMNS)[number];

export const ENFORCEMENT_ANSWERS = ['yes', 'when_online', 'partial', 'no'] as const;
export type EnforcementAnswer = (typeof ENFORCEMENT_ANSWERS)[number];

export const COLUMN_LABEL: Record<EnforcementColumn, string> = {
  consent: 'Consent at the device',
  viewOnly: 'View-only',
  endCurrent: 'Ends a session already open',
  blockNew: 'Blocks new sessions',
};

export const ANSWER_WORDS: Record<EnforcementAnswer, string> = {
  yes: 'Enforced',
  when_online: 'Once the agent polls',
  partial: 'Partly',
  no: 'Not enforced',
};

export interface ModeRow {
  label: string;
  summary: string;
  cells: Record<EnforcementColumn, { answer: EnforcementAnswer; text: string }>;
}

const BLOCK_NEW_LEGACY = 'Revoking access stops new Connects through Rem0te at once. A password someone already has keeps working in RustDesk until the device acknowledges a rotation; rotate after use stages one automatically some hours after each release, where the remote access policy turns it on.';
const END_LEGACY = 'Only all at once. Revoking access or rotating the password does not end a session that is already open. Unlock remote desktop, an approved action (agent 0.192 or later), restarts RustDesk on the device and ends every session there once the agent runs it. It cannot end one session, and nothing happens while the device is offline.';

export const SESSION_MODE_TABLE: Record<SessionMode, ModeRow> = {
  legacy_password: {
    label: 'Legacy: permanent password',
    summary: 'Connect hands the permanent RustDesk password to the launcher, after the release is audited. Allowed only where the remote access policy allows the fallback.',
    cells: {
      consent: { answer: 'no', text: 'No. The permanent password connects without anyone at the device accepting.' },
      viewOnly: { answer: 'no', text: 'No. RustDesk gives full control; Rem0te refuses a view-only Connect it cannot enforce rather than open one with control.' },
      endCurrent: { answer: 'partial', text: END_LEGACY },
      blockNew: { answer: 'partial', text: BLOCK_NEW_LEGACY },
    },
  },
  legacy_no_password: {
    label: 'Legacy: no password',
    summary: 'Connect opens RustDesk without the permanent password, because the remote access policy does not allow it (or a preset technician launches). A device installed by Rem0te accepts only its permanent password, so the session signs in only if someone types a password they already know.',
    cells: {
      consent: { answer: 'no', text: 'No. A device installed by Rem0te accepts only its permanent password and does not ask the person at it; anyone who already knows the password can connect without them.' },
      viewOnly: { answer: 'no', text: 'No. RustDesk gives full control once signed in; Rem0te refuses a view-only Connect it cannot enforce.' },
      endCurrent: { answer: 'partial', text: END_LEGACY },
      blockNew: { answer: 'partial', text: BLOCK_NEW_LEGACY },
    },
  },
  msa_one_time: {
    label: 'Managed Secure Access: one-time password',
    summary: 'A verified managed device. Each Connect is a signed grant with a one-time password, released once to its technician; the permanent password is never handed out.',
    cells: {
      consent: { answer: 'yes', text: 'Yes, when the access controls require it: the agent sets RustDesk to ask the person at the device and reads the setting back. It cannot see whether they accepted.' },
      viewOnly: { answer: 'yes', text: 'Yes. A view-only grant sets RustDesk to view and reads it back; a setting that does not read back refuses the grant.' },
      endCurrent: { answer: 'when_online', text: 'Yes, once the agent polls: Disconnect or a revocation ends the session when the agent receives it. Offline, the session ends at the grant\'s time limit.' },
      blockNew: { answer: 'yes', text: 'Yes. Each password is used once and expires with its grant; nothing is left to reuse.' },
    },
  },
};

export interface ConnectModeFacts {
  /** MSA_GRANTS on this server. */
  msaOn: boolean;
  /** The device is managed AND verified (a verified MsaManagedComputer row). */
  verified: boolean;
  /** The remote access policy's answer for this device. */
  fallback: 'allowed' | 'off';
  /** The person connecting is a preset technician (never handed the password). */
  presetTechnician?: boolean;
}

/**
 * Which row a Connect on this device takes, in words. Verified one-time
 * access is preferred wherever the device is verified managed; otherwise the
 * fallback policy decides. `none`: verified, but the server's switch is off,
 * so Connect is refused until it is switched on or the device rolled back.
 */
export function connectModeFor(f: ConnectModeFacts): { mode: SessionMode | 'none'; text: string } {
  if (f.verified && f.msaOn) return { mode: 'msa_one_time', text: 'Verified one-time access: Connect issues a signed grant with a one-time password.' };
  if (f.verified) return { mode: 'none', text: 'Managed and verified, but Managed Secure Access is switched off on this server: Connect is refused until it is switched on, or the device is rolled back to Legacy. The permanent password is never handed out for a verified device.' };
  const why = f.msaOn ? 'This device is not a verified managed device' : 'Managed Secure Access is off on this server (MSA_GRANTS)';
  if (f.presetTechnician) return { mode: 'legacy_no_password', text: `${why}, so Connect is Legacy. A preset technician is never handed the permanent password.` };
  return f.fallback === 'allowed'
    ? { mode: 'legacy_password', text: `${why}, so Connect is Legacy, and the remote access policy allows the permanent password.` }
    : { mode: 'legacy_no_password', text: `${why}, so Connect is Legacy, and the remote access policy does not allow the permanent password: RustDesk opens without it, and a device installed by Rem0te signs in only with a password someone already knows.` };
}
