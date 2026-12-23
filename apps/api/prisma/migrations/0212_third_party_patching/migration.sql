-- 0.264 (§267, pm.third-party-patching): third-party application patching
-- for the curated catalog. Additive: four tables and six audit actions. No
-- row in ThirdPartyPatchSetting means off, so every existing customer is off
-- after this migration. No backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_SETTINGS_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_UPDATE_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_UPDATE_DEFERRED';
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_DEFERRAL_ENDED';
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_AUTO_PROPOSED';
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_AUTO_REFUSED';

CREATE TABLE "ThirdPartyPatchSetting" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "defaultMode" TEXT NOT NULL DEFAULT 'manual',
    "apps" JSONB NOT NULL DEFAULT '{}',
    "ringDays" INTEGER NOT NULL DEFAULT 0,
    "window" JSONB,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ThirdPartyPatchSetting_pkey" PRIMARY KEY ("customerId"),
    CONSTRAINT "ThirdPartyPatchSetting_defaultMode_check" CHECK ("defaultMode" IN ('manual', 'excluded')),
    CONSTRAINT "ThirdPartyPatchSetting_ringDays_check" CHECK ("ringDays" BETWEEN 0 AND 14),
    CONSTRAINT "ThirdPartyPatchSetting_apps_check" CHECK (jsonb_typeof("apps") = 'object')
);
ALTER TABLE "ThirdPartyPatchSetting" ADD CONSTRAINT "ThirdPartyPatchSetting_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "ThirdPartyRelease" (
    "curatedId" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ThirdPartyRelease_pkey" PRIMARY KEY ("curatedId", "version"),
    CONSTRAINT "ThirdPartyRelease_curatedId_check" CHECK ("curatedId" ~ '^[a-z0-9][a-z0-9-]{1,47}$')
);

CREATE TABLE "ThirdPartyDeferral" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT,
    "curatedId" TEXT NOT NULL,
    "until" TIMESTAMP(3) NOT NULL,
    "reason" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "endedAt" TIMESTAMP(3),
    "endedById" TEXT,
    CONSTRAINT "ThirdPartyDeferral_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ThirdPartyDeferral_until_check" CHECK ("until" > "createdAt" AND "until" <= "createdAt" + INTERVAL '90 days'),
    CONSTRAINT "ThirdPartyDeferral_ended_check" CHECK (("endedAt" IS NULL) = ("endedById" IS NULL))
);
CREATE INDEX "ThirdPartyDeferral_customerId_curatedId_idx" ON "ThirdPartyDeferral"("customerId", "curatedId");

CREATE TABLE "ThirdPartyAutoRequest" (
    "id" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "curatedId" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "attempt" INTEGER NOT NULL,
    "jobId" TEXT,
    "code" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ThirdPartyAutoRequest_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ThirdPartyAutoRequest_attempt_check" CHECK ("attempt" BETWEEN 1 AND 3)
);
CREATE UNIQUE INDEX "ThirdPartyAutoRequest_endpointId_curatedId_version_attempt_key" ON "ThirdPartyAutoRequest"("endpointId", "curatedId", "version", "attempt");
CREATE INDEX "ThirdPartyAutoRequest_customerId_createdAt_idx" ON "ThirdPartyAutoRequest"("customerId", "createdAt");
