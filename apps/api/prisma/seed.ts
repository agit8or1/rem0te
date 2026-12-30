import { PrismaClient, RoleType, UserStatus } from '@prisma/client';
import * as argon2 from 'argon2';
import { randomInt } from 'node:crypto';
import { FLOOR_POLICY, PASSWORD_FLOOR, PASSWORD_MAX, passwordBreaks } from '../src/auth/password-policy';
import { normalizeUsername } from '../src/auth/username';

const prisma = new PrismaClient();

/**
 * The Rem0te authorization model has three levels. Platform Admin is a flag
 * on the User (`isPlatformAdmin`), not a Role row, so only the two business
 * levels are seeded here.
 */
const SYSTEM_ROLES: { name: string; type: RoleType; description: string }[] = [
  {
    name: 'Business Owner',
    type: RoleType.BUSINESS_OWNER,
    description: 'Full administrative control of a single business.',
  },
  {
    name: 'Business User',
    type: RoleType.BUSINESS_USER,
    description: 'Access limited to the capabilities granted by the Business Owner.',
  },
];

async function main() {
  console.log('Seeding database...');

  // ── Platform admin ────────────────────────────────────────────────────────
  const adminEmail = process.env.SEED_ADMIN_EMAIL ?? 'admin@reboot-remote.local';
  const adminPassword = process.env.SEED_ADMIN_PASSWORD ?? generatePassword();
  // 0.178 (§168): the first administrator is made before any tenant exists,
  // so its password meets the floor (12 to 256 characters); the tenant's own
  // rule applies from the first change. Checked only when the account is new.
  const adminExists = await prisma.user.findUnique({ where: { email: adminEmail }, select: { id: true } });
  if (!adminExists && passwordBreaks(adminPassword, FLOOR_POLICY).length) {
    throw new Error(`SEED_ADMIN_PASSWORD must be ${PASSWORD_FLOOR} to ${PASSWORD_MAX} characters`);
  }
  const adminHash = await argon2.hash(adminPassword, { type: argon2.argon2id });

  // 0.323 (§343): the first administrator signs in as `admin`
  // (SEED_ADMIN_USERNAME overrides it), as ClientSt0r's does. Only for a new
  // account: a re-run never renames an existing one. If the name is somehow
  // taken already, the account gets one from its email (migration 0410's
  // trigger) and the seed says so.
  const wantedUsername = normalizeUsername(process.env.SEED_ADMIN_USERNAME?.trim() || 'admin');
  const usernameTaken = !adminExists
    && !!(await prisma.user.findFirst({ where: { OR: [{ username: wantedUsername }, { email: wantedUsername }] }, select: { id: true } }));
  const admin = await prisma.user.upsert({
    where: { email: adminEmail },
    update: {},
    create: {
      email: adminEmail,
      ...(usernameTaken ? {} : { username: wantedUsername }),
      passwordHash: adminHash,
      firstName: 'Platform',
      lastName: 'Admin',
      status: UserStatus.ACTIVE,
      isPlatformAdmin: true,
    },
  });
  console.log(`Platform admin: ${admin.email} (username ${admin.username})`);
  if (usernameTaken) console.log(`SEED_ADMIN_USERNAME ${wantedUsername} is taken; the admin's username is ${admin.username}.`);

  // ── Platform container ────────────────────────────────────────────────────
  // Internal only. Businesses (Customer rows) are the security boundary and
  // are created by the operator from the Businesses screen.
  const platformName = process.env.SEED_TENANT_NAME ?? 'Rem0te';
  const platformSlug = process.env.SEED_TENANT_SLUG ?? 'default';
  const rustdeskRelayHost = process.env.RUSTDESK_RELAY_HOST ?? null;
  const rustdeskPublicKey = process.env.RUSTDESK_PUBLIC_KEY ?? null;

  let platform = await prisma.tenant.findUnique({ where: { slug: platformSlug } });
  if (!platform) {
    platform = await prisma.tenant.create({
      data: {
        name: platformName,
        slug: platformSlug,
        settings: {
          create: {
            requireMfa: false,
            sessionTimeoutMinutes: 480,
            passwordMinLength: 12,
            allowPasswordReset: true,
            rustdeskRelayHost,
            rustdeskPublicKey,
          },
        },
        branding: {
          create: {
            portalTitle: `${platformName} Remote Support`,
            accentColor: '#3B82F6',
          },
        },
      },
    });
    console.log(`Platform initialised: ${platform.name}`);
  } else {
    if (rustdeskRelayHost || rustdeskPublicKey) {
      await prisma.tenantSettings.updateMany({
        where: { tenantId: platform.id },
        data: {
          ...(rustdeskRelayHost ? { rustdeskRelayHost } : {}),
          ...(rustdeskPublicKey ? { rustdeskPublicKey } : {}),
        },
      });
    }
    console.log(`Platform exists: ${platform.name}`);
  }

  // ── System roles ──────────────────────────────────────────────────────────
  for (const role of SYSTEM_ROLES) {
    const existing = await prisma.role.findFirst({
      where: { tenantId: platform.id, type: role.type },
    });
    if (!existing) {
      await prisma.role.create({
        data: {
          tenantId: platform.id,
          name: role.name,
          type: role.type,
          description: role.description,
          isSystem: true,
        },
      });
      console.log(`Role created: ${role.name}`);
    }
  }

  // ── Platform settings ─────────────────────────────────────────────────────
  // Quick Connect ships OFF; the operator enables it deliberately.
  await prisma.platformSettings.upsert({
    where: { id: 'singleton' },
    update: {},
    create: { id: 'singleton' },
  });

  console.log('\nSeed complete.');
  console.log(`  Platform admin: ${adminEmail} / ${adminPassword}`);
  console.log('  Change the admin password after first login.');
  console.log('  Next: create a Business, then add its Business Owner.');
}

/**
 * A generated first password (0.178, §168): 20 characters with at least one
 * upper-case and one lower-case letter, a digit and a symbol, so it meets the
 * schema's default tenant rule (mixed case and a special character) as well
 * as the floor. randomInt, not Math.random.
 */
function generatePassword(len = 20): string {
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghjkmnpqrstuvwxyz', '23456789', '!@#$%'];
  const all = sets.join('');
  const out = sets.map((c) => c[randomInt(c.length)]);
  while (out.length < len) out.push(all[randomInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = randomInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}

main()
  .catch((e) => {
    console.error('Seed failed:', e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
