import { z } from 'zod';
import { connectProblems, secretProblems } from './secret-rules';

const HEX64 = /^[0-9a-fA-F]{64}$/;
const ZERO_KEY = '0'.repeat(64);

const configSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().default(3001),
  API_PORT: z.coerce.number().default(3001),
  API_PREFIX: z.string().default('api'),
  JWT_SECRET: z.string().min(32).refine(
    (v) => v !== 'change_me' && !/^changeme/i.test(v),
    { message: 'JWT_SECRET is set to a placeholder value — generate a real 32+ byte random secret' },
  ),
  JWT_EXPIRES_IN: z.string().default('8h'),
  LAUNCHER_TOKEN_SECRET: z.string().min(16).refine(
    (v) => v !== 'change_me' && !/^changeme/i.test(v),
    { message: 'LAUNCHER_TOKEN_SECRET is set to a placeholder — generate a real random secret' },
  ),
  LAUNCHER_TOKEN_TTL_SECONDS: z.coerce.number().default(120),
  ENCRYPTION_KEY: z.string()
    .regex(HEX64, 'ENCRYPTION_KEY must be exactly 64 lowercase hex characters (32 bytes)')
    .refine(
      (v) => v.toLowerCase() !== ZERO_KEY,
      { message: 'ENCRYPTION_KEY is the placeholder all-zeros value — generate a real key: openssl rand -hex 32' },
    ),
  MFA_ISSUER: z.string().default('RebootRemote'),
  DATABASE_URL: z.string(),
  FRONTEND_URL: z.string().default('http://localhost:3000'),
  PUBLIC_API_URL: z.string().default('http://localhost:3001'),
  APP_URL: z.string().default('http://localhost:3000'),
  // Passkeys. Default: the host and origin of FRONTEND_URL, where the web app
  // (and, through its rewrite, the API) is served.
  WEBAUTHN_RP_ID: z.string().optional(),
  WEBAUTHN_ORIGIN: z.string().optional(),
  // Development only: let an OIDC provider on 127.0.0.1/localhost use plain
  // HTTP. Every other issuer must be HTTPS whatever this says.
  OIDC_ALLOW_INSECURE_LOOPBACK: z.enum(['true', 'false']).default('false'),
  CLAIM_TOKEN_TTL_HOURS: z.coerce.number().default(48),
  THROTTLE_TTL_SECONDS: z.coerce.number().default(60),
  THROTTLE_LIMIT: z.coerce.number().default(100),
  RUSTDESK_HOST: z.string().optional(),
  RUSTDESK_PUBLIC_KEY: z.string().optional(),
  COOKIE_SECURE: z.coerce.boolean().default(false),
  SEED_ADMIN_EMAIL: z.string().email().optional(),
  SEED_ADMIN_PASSWORD: z.string().optional(),
  SEED_TECH_EMAIL: z.string().email().optional(),
  SEED_TECH_PASSWORD: z.string().optional(),
  // 0.186 (§176): optional operator tokens, checked by secret-rules.ts when set.
  HEALTH_TOKEN: z.string().optional(),
  AUDIT_EXPORT_TOKEN: z.string().optional(),
  // 0.262 (§265): session recordings are kept only when both are set; the key
  // is checked by secret-rules.ts, the directory must be an absolute path.
  SESSION_RECORDING_KEY: z.string().optional(),
  SESSION_RECORDING_KEY_PREVIOUS: z.string().optional(),
  SESSION_RECORDING_DIR: z.string().regex(/^\//, 'SESSION_RECORDING_DIR must be an absolute path').optional(),
  // 0.271 (§274): Agit8or Connect, off unless exactly 'on'. The master key
  // seals every connection's private keys and is checked by secret-rules.ts
  // (connectProblems) whenever it is set, and required when Connect is on.
  AGIT8OR_CONNECT: z.string().optional(),
  CONNECT_MASTER_KEY: z.string().optional(),
  CONNECT_MASTER_KEY_PREVIOUS: z.string().optional(),
  CONNECT_PUBLIC_BASE: z.string().optional(),
}).refine(
  // 0.183 (§173): a launcher token signed with the session secret would be
  // one signature away from a session; the two secrets must differ.
  (c) => c.JWT_SECRET !== c.LAUNCHER_TOKEN_SECRET,
  { message: 'LAUNCHER_TOKEN_SECRET must differ from JWT_SECRET — generate a separate random secret', path: ['LAUNCHER_TOKEN_SECRET'] },
).superRefine((c, ctx) => {
  // 0.186 (§176, R08): the rest of the secret rules (secret-rules.ts), so a
  // weak or reused secret stops boot instead of signing anything.
  for (const p of secretProblems(c)) ctx.addIssue({ code: 'custom', path: [p.path], message: p.message });
  for (const p of connectProblems(c)) ctx.addIssue({ code: 'custom', path: [p.path], message: p.message });
});

export type AppConfig = z.infer<typeof configSchema>;

export function validateConfig(config: Record<string, unknown>): AppConfig {
  const result = configSchema.safeParse(config);
  if (!result.success) {
    const issues = result.error.issues
      .map((i) => `  ${i.path.join('.')}: ${i.message}`)
      .join('\n');
    throw new Error(`Configuration validation failed:\n${issues}`);
  }
  return result.data;
}

export default (): AppConfig => validateConfig(process.env as Record<string, unknown>);
