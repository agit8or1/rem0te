/**
 * A TOTP code that will still be valid when the request carrying it arrives
 * (0.190). The API checks codes with otplib's default window of 0, so a code
 * generated in the last moment of a 30-second step reaches the server in the
 * next one and is refused (401): e2e-sso-identity's "after the TOTP code the
 * SSO session is bound" failed that way in CI. Generate only at least
 * `into` seconds into a step and with at least `left` seconds of it to run;
 * otherwise wait for the next step, `into` seconds in. Test-only.
 */
const STEP = 30;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Wait until a code generated now has at least `left` seconds to run and is `into` seconds into its step. */
export async function freshWindow({ into = 3, left = 8 } = {}) {
  const at = (Date.now() / 1000) % STEP;
  if (at >= into && STEP - at >= left) return;
  const wait = at < into ? into - at : STEP - at + into;
  await sleep(Math.ceil(wait * 1000));
}

/** `authenticator.generate(secret)`, at a moment the code will survive the round trip. */
export async function freshTotp(authenticator, secret, opts) {
  await freshWindow(opts);
  return authenticator.generate(secret);
}
