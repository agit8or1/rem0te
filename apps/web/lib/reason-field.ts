/**
 * The reason a confirmation can ask for (0.249, ux.patching-reason-prompts):
 * the one confirmation dialog (`useConfirm`) takes an optional `reason`
 * field in place of `window.prompt`, which could not be themed, was not
 * checked by axe, and dropped a reason under three characters without a word.
 *
 * Pure: no import, no clock, no request, so the rules are unit-tested
 * (apps/web/scripts/unit-reason-field.mjs) exactly as the dialog applies them.
 *
 * The bounds are the API's, never looser: the server trims, then checks the
 * length, and zod 4 counts a length in code points (an emoji is one), so
 * this does too. The field's own `maxLength` caps what is typed at
 * `maxLength` UTF-16 units before trimming, which is never more than the
 * server accepts (an emoji is two units there, so it is only ever stricter).
 */

export interface ReasonField {
  /** The field's visible label, the question it answers. */
  label: string;
  /** Required: the confirm button stays disabled until the reason is long enough. */
  required: boolean;
  /** At least this many characters, after trimming (a required field's lower bound). */
  minLength: number;
  /** At most this many characters, after trimming; the field also refuses typing past it. */
  maxLength: number;
  /** Shown under the field, e.g. where the reason is recorded. */
  hint?: string;
}

/**
 * The bounds of every patching reason the console asks for: the patch
 * policy's Revoke (`PatchPolicyService.revoke`), a deployment's pause, resume
 * and cancel (`PatchingService.setStatus`) and a company-wide policy's Retire
 * (`PatchSeriesService.retire`) each parse `{ reason: z.string().trim().min(3).max(300) }`.
 */
export const PATCHING_REASON_BOUNDS = { required: true, minLength: 3, maxLength: 300 } as const;

export interface ReasonState {
  /** The reason may be sent. */
  ok: boolean;
  /** What is sent: the value trimmed ('' for an optional field left empty). */
  value: string;
  /** Characters used, after trimming, in code points (as the API counts). */
  used: number;
  /** Why it cannot be sent yet, in words; '' when it can. */
  problem: string;
}

/** Whether `raw` may be sent as the reason for `field`, and what is sent. */
export function reasonState(raw: string, field: Pick<ReasonField, 'required' | 'minLength' | 'maxLength'>): ReasonState {
  const value = (raw ?? '').trim();
  // Code points, as zod counts them: [...'é😀'].length is 2, 'é😀'.length is 3.
  const used = Array.from(value).length;
  const min = Math.max(field.required ? 1 : 0, field.minLength);
  if (!field.required && used === 0) return { ok: true, value: '', used, problem: '' };
  if (used < min) return { ok: false, value, used, problem: used === 0 ? 'A reason is required.' : `At least ${min} characters.` };
  if (used > field.maxLength) return { ok: false, value, used, problem: `At most ${field.maxLength} characters.` };
  return { ok: true, value, used, problem: '' };
}

/** The line under the field: its bounds and how much is used, e.g. "Required, 3 to 300 characters · 12/300". */
export function reasonHintText(raw: string, field: Pick<ReasonField, 'required' | 'minLength' | 'maxLength'>): string {
  const { used } = reasonState(raw, field);
  const min = Math.max(field.required ? 1 : 0, field.minLength);
  const bounds = field.required ? `Required, ${min} to ${field.maxLength} characters` : `Optional, up to ${field.maxLength} characters`;
  return `${bounds} · ${used}/${field.maxLength}`;
}
