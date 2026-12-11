/**
 * The screen-reader lab's refusals (0.159, §151). Pure: no import, no clock.
 * They are e2e-ui.mjs's, word for word in effect: a test stack never touches
 * production or the docs stack, and never a database that is not a test or
 * scratch one.
 */
export const FORBIDDEN_PORTS = Object.freeze([3000, 3001, 443, 4000, 4001]);
export const DEFAULT_WEB_PORT = 3511;
export const DEFAULT_API_PORT = 3512;

/** Why this configuration is refused, or null. Checked before anything starts or connects. */
export function refusal({ webPort, apiPort, databaseUrl }) {
  for (const p of [webPort, apiPort]) {
    if (!Number.isInteger(p) || p < 1024 || p > 65535) return `Refusing port ${p}: not a port this lab may use`;
    if (FORBIDDEN_PORTS.includes(p)) return `Refusing port ${p}: 3000/3001/443 are production and 4000/4001 the docs stack`;
  }
  if (webPort === apiPort) return 'Refusing the same port for the web and the API';
  const db = String(databaseUrl ?? '');
  if (!/^postgres(?:ql)?:\/\//.test(db)) return 'Refusing to run: DATABASE_URL is not a PostgreSQL address';
  const name = db.split('/').pop()?.split('?')[0] ?? '';
  if (!/test|scratch/.test(name)) return `Refusing to run: database "${name}" is not a test or scratch database`;
  return null;
}

/** The lab's own origins: loopback over http, never https. */
export function origins({ webPort, apiPort }) {
  return { web: `http://127.0.0.1:${webPort}`, api: `http://127.0.0.1:${apiPort}` };
}

/**
 * Only a GitHub-hosted runner may be driven by a real screen reader: the lab
 * starts NVDA or VoiceOver, takes the keyboard and the front window, and its
 * setup step changes the operating system's settings (§147's rule).
 */
export function realRunRefusal(env) {
  if (env.GITHUB_ACTIONS !== 'true' || env.RUNNER_ENVIRONMENT !== 'github-hosted') {
    return 'Refusing to drive a screen reader here: the real run is for a disposable GitHub-hosted runner only (use --dry-run or --stack-check)';
  }
  return null;
}
