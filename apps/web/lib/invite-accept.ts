/**
 * The /accept-invite page's decisions (0.166, §157, `in.invite-accept-flow`).
 *
 * Pure: no import, no clock, no fetch. The API decides everything; this only
 * names what the page shows next, from the API's own answer.
 */

/** The link's token: 64 lowercase hex, as the API makes it. */
export const INVITE_TOKEN_RE = /^[0-9a-f]{64}$/;

/** The floor the API applies (a tenant may ask for more; the API says so). */
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 256;

export type AcceptStep = 'signin' | 'existing' | 'enrol';

/** What follows a 200 from POST /auth/invite/accept. */
export function stepAfterAccept(data: { outcome?: unknown; mfaEnrolment?: unknown } | null | undefined): AcceptStep | null {
  if (data?.outcome === 'existing_account') return 'existing';
  if (data?.outcome === 'password_set') return data.mfaEnrolment === true ? 'enrol' : 'signin';
  return null;
}

/** A refusal in words: the API's own message when it sent one. */
export function acceptError(body: { code?: unknown; message?: unknown } | null | undefined): string {
  if (typeof body?.message === 'string' && body.message.length > 0) return body.message;
  if (body?.code === 'INVITE_NOT_VALID') return 'This invitation link is not valid: it has expired, has already been used, or was replaced by a newer one.';
  return 'The invitation could not be accepted. Try again shortly.';
}

/** The form's own check before anything is sent; the API checks again. */
export function passwordFormProblem(password: string, confirm: string): string | null {
  if (password.length < PASSWORD_MIN) return `Use at least ${PASSWORD_MIN} characters.`;
  if (password.length > PASSWORD_MAX) return `Use at most ${PASSWORD_MAX} characters.`;
  if (password !== confirm) return 'The two passwords are not the same.';
  return null;
}
