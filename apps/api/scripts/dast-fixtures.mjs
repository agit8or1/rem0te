#!/usr/bin/env node
/**
 * Synthetic data for the DAST run (0.187, §177; scripts/dast-zap.sh).
 *
 *   DATABASE_URL=postgresql://…/<name with "test"> node scripts/dast-fixtures.mjs --key-file FILE
 *
 * Writes into a throwaway database (refused unless its name contains "test"):
 * one customer and site, its Business Owner (a password nobody knows), two
 * computers with no agent, and one API key holding every public scope, made
 * the way ApiKeysService makes one (only its SHA-256 is stored). The raw key
 * is written to FILE with mode 0600 for ZAP's Authorization header and is
 * never printed. Nothing real: no RustDesk id, address or credential.
 */
import { PrismaClient } from '@prisma/client';
import { createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { URL } from 'node:url';

const DB = process.env.DATABASE_URL ?? '';
const dbName = (() => { try { return new URL(DB).pathname.replace(/^\//, ''); } catch { return ''; } })();
if (!/test/.test(dbName)) {
  console.error(`dast-fixtures: refusing database "${dbName}": its name must contain "test"`);
  process.exit(2);
}
const i = process.argv.indexOf('--key-file');
const keyFile = i > 0 ? process.argv[i + 1] : null;
if (!keyFile) { console.error('usage: dast-fixtures.mjs --key-file FILE'); process.exit(2); }

const SCOPES = ['companies:read', 'companies:write', 'users:read', 'users:write', 'computers:read', 'computers:write',
  'sessions:read', 'enrollment:write', 'audit:read', 'security:read', 'security:reassess', 'security:remediation:request'];

const prisma = new PrismaClient();
try {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('no tenant: run the seed first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  if (!roleOwner) throw new Error('no BUSINESS_OWNER role: run the seed first');
  const sfx = randomBytes(3).toString('hex');
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DAST customer ${sfx}` } });
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: biz.id, name: `DAST site ${sfx}` } });
  const owner = await prisma.user.create({ data: {
    email: `dast-owner-${sfx}@test.invalid`, passwordHash: `!dast-${randomBytes(16).toString('hex')}`,
    firstName: 'DAST', lastName: 'Owner', status: 'ACTIVE',
  } });
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: roleOwner.id, capabilities: [] } });
  for (const n of [1, 2]) {
    await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, siteId: site.id, name: `dast-pc-${n}-${sfx}`, hostname: `DAST-PC-${n}`,
      platform: 'Windows', status: 'ACTIVE',
    } });
  }
  const raw = `rk_${randomBytes(24).toString('hex')}`;
  await prisma.apiKey.create({ data: {
    tenantId: tenant.id, customerId: biz.id, createdById: owner.id, name: `DAST ${sfx}`,
    keyHash: createHash('sha256').update(raw).digest('hex'), keyPrefix: raw.slice(0, 12), scopes: SCOPES,
  } });
  writeFileSync(keyFile, raw, { mode: 0o600 });
  console.log(`dast-fixtures: customer ${biz.id}, site, owner, two computers and an API key with ${SCOPES.length} scopes (key written to the key file)`);
} finally {
  await prisma.$disconnect();
}
