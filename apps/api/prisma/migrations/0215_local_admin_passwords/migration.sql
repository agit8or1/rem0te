-- 0.268 (§271, sec.local-admin-passwords): local administrator password
-- rotation with escrow. Each customer's policy (off by default), the escrow
-- key pair (private half sealed), escrowed passwords (sealed ciphertext,
-- never plaintext), each computer's rotation state, and eight audit actions.
-- Additive: four new tables, no backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_POLICY_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_ROTATION_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_ROTATION_NOT_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_ESCROWED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_ESCROW_REJECTED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_PASSWORD_REVEALED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_REVEAL_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_ESCROW_KEY_CREATED';

CREATE TABLE "LocalAdminPolicy" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "accountName" TEXT NOT NULL,
    "createIfMissing" BOOLEAN NOT NULL DEFAULT false,
    "passwordLength" INTEGER NOT NULL DEFAULT 20,
    "charset" TEXT NOT NULL DEFAULT 'alnum_symbols',
    "rotationDays" INTEGER NOT NULL DEFAULT 30,
    "rotateAfterReveal" BOOLEAN NOT NULL DEFAULT true,
    "revealRotationHours" INTEGER NOT NULL DEFAULT 24,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LocalAdminPolicy_pkey" PRIMARY KEY ("customerId"),
    -- The closed values the signed plan carries (catalog.ts, localadmin.go).
    CONSTRAINT "LocalAdminPolicy_account_check" CHECK ("accountName" ~ '^[A-Za-z][A-Za-z0-9._-]{0,19}$' AND "accountName" !~ '\.$'),
    CONSTRAINT "LocalAdminPolicy_length_check" CHECK ("passwordLength" IN (16, 20, 24, 32)),
    CONSTRAINT "LocalAdminPolicy_charset_check" CHECK ("charset" IN ('alnum', 'alnum_symbols')),
    CONSTRAINT "LocalAdminPolicy_days_check" CHECK ("rotationDays" IN (7, 14, 30, 60, 90)),
    CONSTRAINT "LocalAdminPolicy_hours_check" CHECK ("revealRotationHours" IN (1, 4, 8, 24, 72))
);
ALTER TABLE "LocalAdminPolicy" ADD CONSTRAINT "LocalAdminPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LocalAdminEscrowKey" (
    "id" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "publicKey" TEXT NOT NULL,
    "privateKeyEnc" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "retiredAt" TIMESTAMP(3),
    CONSTRAINT "LocalAdminEscrowKey_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "LocalAdminEscrowKey_keyId_key" ON "LocalAdminEscrowKey"("keyId");
-- One active key: two first uses racing both insert, one wins.
CREATE UNIQUE INDEX "LocalAdminEscrowKey_one_active" ON "LocalAdminEscrowKey"((true)) WHERE "retiredAt" IS NULL;

CREATE TABLE "LocalAdminEscrow" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "accountName" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "sealed" TEXT,
    "ciphertextSha256" TEXT NOT NULL,
    "commitment" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "confirmedAt" TIMESTAMP(3),
    "erasedAt" TIMESTAMP(3),
    "revealCount" INTEGER NOT NULL DEFAULT 0,
    "lastRevealedAt" TIMESTAMP(3),
    CONSTRAINT "LocalAdminEscrow_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "LocalAdminEscrow_state_check" CHECK ("state" IN ('pending', 'current', 'superseded')),
    -- Superseded means erased: a password no longer the account's is not kept.
    CONSTRAINT "LocalAdminEscrow_superseded_erased_check" CHECK ("state" <> 'superseded' OR ("sealed" IS NULL AND "erasedAt" IS NOT NULL)),
    CONSTRAINT "LocalAdminEscrow_current_confirmed_check" CHECK ("state" <> 'current' OR ("sealed" IS NOT NULL AND "confirmedAt" IS NOT NULL)),
    CONSTRAINT "LocalAdminEscrow_hashes_check" CHECK ("ciphertextSha256" ~ '^[0-9a-f]{64}$' AND "commitment" ~ '^[0-9a-f]{64}$')
);
CREATE UNIQUE INDEX "LocalAdminEscrow_jobId_key" ON "LocalAdminEscrow"("jobId");
CREATE INDEX "LocalAdminEscrow_endpointId_createdAt_idx" ON "LocalAdminEscrow"("endpointId", "createdAt");
CREATE INDEX "LocalAdminEscrow_customerId_idx" ON "LocalAdminEscrow"("customerId");
-- One current password per computer.
CREATE UNIQUE INDEX "LocalAdminEscrow_one_current" ON "LocalAdminEscrow"("endpointId") WHERE "state" = 'current';
ALTER TABLE "LocalAdminEscrow" ADD CONSTRAINT "LocalAdminEscrow_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "LocalAdminDevice" (
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "laps" JSONB,
    "lapsAt" TIMESTAMP(3),
    "revealRotationDueAt" TIMESTAMP(3),
    "lastAttemptAt" TIMESTAMP(3),
    "lastAttemptCode" TEXT,
    "lastAttemptMessage" TEXT,
    "lastJobId" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "LocalAdminDevice_pkey" PRIMARY KEY ("endpointId")
);
ALTER TABLE "LocalAdminDevice" ADD CONSTRAINT "LocalAdminDevice_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
