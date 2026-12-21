-- 0.253 (§254, pm.user-deferral): notices to the person at the device before
-- a patch policy installs updates or restarts it, and deferral limits. The
-- setting is the portal's own (a JSON column on the policy and on the series),
-- not part of the signed document: it can only hold a device back from a
-- plan, never widen one. Additive: two nullable columns (null is today's
-- behaviour, no notice and no deferral), two tables, five audit actions. No
-- backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'PATCH_USER_NOTICE_SETTINGS_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'PATCH_USER_DEFERRED';
ALTER TYPE "ActivityAction" ADD VALUE 'PATCH_USER_DEFERRAL_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE 'PATCH_USER_NOT_NOTIFIED';
ALTER TYPE "ActivityAction" ADD VALUE 'PATCH_FORCED_AFTER_DEADLINE';

ALTER TABLE "PatchPolicy" ADD COLUMN "userNotice" JSONB;
ALTER TABLE "PatchPolicySeries" ADD COLUMN "userNotice" JSONB;

CREATE TABLE "PatchUserNotice" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "policyId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "issuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "roundStartedAt" TIMESTAMP(3) NOT NULL,
    "deadlineAt" TIMESTAMP(3) NOT NULL,
    "deferrals" INTEGER NOT NULL DEFAULT 0,
    "deferredUntil" TIMESTAMP(3),
    "shownAt" TIMESTAMP(3),
    "shownUser" TEXT,
    "continuedAt" TIMESTAMP(3),
    "continuedUser" TEXT,
    "cannotShow" TEXT,
    "notNotifiedAt" TIMESTAMP(3),
    "notNotifiedReason" TEXT,
    "resolvedAt" TIMESTAMP(3),
    "resolution" TEXT,
    CONSTRAINT "PatchUserNotice_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PatchUserNotice_kind_check" CHECK ("kind" IN ('install', 'restart')),
    CONSTRAINT "PatchUserNotice_resolution_check" CHECK (("resolvedAt" IS NULL AND "resolution" IS NULL) OR ("resolvedAt" IS NOT NULL AND "resolution" IN ('continued', 'no_answer', 'not_notified', 'deadline', 'notices_off'))),
    CONSTRAINT "PatchUserNotice_deferrals_check" CHECK ("deferrals" >= 0 AND "deferrals" <= 10),
    -- A deferral never runs past the deadline.
    CONSTRAINT "PatchUserNotice_deferral_deadline" CHECK ("deferredUntil" IS NULL OR "deferredUntil" <= "deadlineAt")
);
-- One open notice per device and kind: it carries the count and the deadline.
CREATE UNIQUE INDEX "PatchUserNotice_one_open" ON "PatchUserNotice"("endpointId", "kind") WHERE "resolvedAt" IS NULL;
CREATE INDEX "PatchUserNotice_endpointId_kind_resolvedAt_idx" ON "PatchUserNotice"("endpointId", "kind", "resolvedAt");
CREATE INDEX "PatchUserNotice_policyId_issuedAt_idx" ON "PatchUserNotice"("policyId", "issuedAt");
ALTER TABLE "PatchUserNotice" ADD CONSTRAINT "PatchUserNotice_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "PatchUserNotice" ADD CONSTRAINT "PatchUserNotice_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "PatchPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "PatchUserDeferral" (
    "id" TEXT NOT NULL,
    "noticeId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "number" INTEGER NOT NULL,
    "localUser" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "until" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "PatchUserDeferral_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PatchUserDeferral_number_check" CHECK ("number" >= 1 AND "number" <= 10),
    CONSTRAINT "PatchUserDeferral_until_check" CHECK ("until" > "at")
);
CREATE UNIQUE INDEX "PatchUserDeferral_noticeId_number_key" ON "PatchUserDeferral"("noticeId", "number");
CREATE INDEX "PatchUserDeferral_endpointId_at_idx" ON "PatchUserDeferral"("endpointId", "at");
ALTER TABLE "PatchUserDeferral" ADD CONSTRAINT "PatchUserDeferral_noticeId_fkey" FOREIGN KEY ("noticeId") REFERENCES "PatchUserNotice"("id") ON DELETE CASCADE ON UPDATE CASCADE;
