-- 0.188 (R05, §178; docs/approved-actions.md, docs/staged-patching.md).
--
-- Signed policies expire after 90 days by default; "never expires" is an
-- explicit, audited exception with a periodic review. This reverses part of
-- §76 (0.63, "Policies shouldnt expire") at the owner's request (2026-12-10).
-- The signed documents are unchanged: a document still carries exactly one
-- of `expiresAt` or `expiry: "never"`.
--
-- 1. Who chose "never expires" and when, the review due date and the last
--    review, on PatchPolicy, PatchPolicySeries and AutomationPolicy.
-- 2. The upgrade step: every never-expiring policy that is live (awaiting
--    approval or active, and not revoked) is KEPT, never expired. It is
--    flagged `neverExpireLegacy` (shown as "needs review") with its first
--    review due 30 days from the upgrade (UPGRADE_REVIEW_DAYS). A series
--    revision's review is its series'; every active series is marked
--    `neverExpires: true` in its settings (its revisions never expired from
--    0.63, and keep not expiring), its pre-0.63 `expiresInDays` dropped, and
--    flagged the same way.
-- 3. PolicyExpiryReminder: one claim per policy, reason, due date and
--    threshold (14, 3, 1), insert-only.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'POLICY_NEVER_EXPIRE_GRANTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'POLICY_REVIEWED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'POLICY_EXPIRY_REMINDED';

ALTER TABLE "PatchPolicy"
  ADD COLUMN "neverExpireById" TEXT,
  ADD COLUMN "neverExpireAt" TIMESTAMP(3),
  ADD COLUMN "neverExpireLegacy" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "reviewDueAt" TIMESTAMP(3),
  ADD COLUMN "reviewedAt" TIMESTAMP(3),
  ADD COLUMN "reviewedById" TEXT;
ALTER TABLE "AutomationPolicy"
  ADD COLUMN "neverExpireById" TEXT,
  ADD COLUMN "neverExpireAt" TIMESTAMP(3),
  ADD COLUMN "neverExpireLegacy" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "reviewDueAt" TIMESTAMP(3),
  ADD COLUMN "reviewedAt" TIMESTAMP(3),
  ADD COLUMN "reviewedById" TEXT;
ALTER TABLE "PatchPolicySeries"
  ADD COLUMN "neverExpireById" TEXT,
  ADD COLUMN "neverExpireAt" TIMESTAMP(3),
  ADD COLUMN "neverExpireLegacy" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "reviewDueAt" TIMESTAMP(3),
  ADD COLUMN "reviewedAt" TIMESTAMP(3),
  ADD COLUMN "reviewedById" TEXT;

-- The upgrade: keep, flag, review due in 30 days. A hand-made policy only
-- (a series revision's review is its series').
UPDATE "PatchPolicy" SET "neverExpireLegacy" = true, "reviewDueAt" = CURRENT_TIMESTAMP + interval '30 days'
  WHERE "expiresAt" IS NULL AND "seriesId" IS NULL AND "status" IN ('AWAITING_APPROVAL', 'ACTIVE') AND "revokedAt" IS NULL;
UPDATE "AutomationPolicy" SET "neverExpireLegacy" = true, "reviewDueAt" = CURRENT_TIMESTAMP + interval '30 days'
  WHERE "expiresAt" IS NULL AND "status" IN ('AWAITING_APPROVAL', 'ACTIVE') AND "revokedAt" IS NULL;
UPDATE "PatchPolicySeries"
  SET "settings" = ("settings"::jsonb - 'expiresInDays') || '{"neverExpires": true}'::jsonb,
      "neverExpireLegacy" = true, "reviewDueAt" = CURRENT_TIMESTAMP + interval '30 days'
  WHERE "status" = 'active';

-- The exception's two fields are all or nothing, only on a policy that never
-- expires (a series carries no expiresAt), and a review names its reviewer.
ALTER TABLE "PatchPolicy"
  ADD CONSTRAINT "PatchPolicy_never_expire_check" CHECK (("neverExpireById" IS NULL) = ("neverExpireAt" IS NULL) AND ("neverExpireAt" IS NULL OR "expiresAt" IS NULL)),
  ADD CONSTRAINT "PatchPolicy_review_check" CHECK (("reviewedAt" IS NULL) = ("reviewedById" IS NULL) AND ("reviewDueAt" IS NULL OR "expiresAt" IS NULL) AND (NOT "neverExpireLegacy" OR "neverExpireAt" IS NULL));
ALTER TABLE "AutomationPolicy"
  ADD CONSTRAINT "AutomationPolicy_never_expire_check" CHECK (("neverExpireById" IS NULL) = ("neverExpireAt" IS NULL) AND ("neverExpireAt" IS NULL OR "expiresAt" IS NULL)),
  ADD CONSTRAINT "AutomationPolicy_review_check" CHECK (("reviewedAt" IS NULL) = ("reviewedById" IS NULL) AND ("reviewDueAt" IS NULL OR "expiresAt" IS NULL) AND (NOT "neverExpireLegacy" OR "neverExpireAt" IS NULL));
ALTER TABLE "PatchPolicySeries"
  ADD CONSTRAINT "PatchPolicySeries_never_expire_check" CHECK (("neverExpireById" IS NULL) = ("neverExpireAt" IS NULL)),
  ADD CONSTRAINT "PatchPolicySeries_review_check" CHECK (("reviewedAt" IS NULL) = ("reviewedById" IS NULL) AND (NOT "neverExpireLegacy" OR "neverExpireAt" IS NULL));

CREATE TABLE "PolicyExpiryReminder" (
    "id" TEXT NOT NULL,
    "policyKind" TEXT NOT NULL,
    "policyId" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "dueAt" TIMESTAMP(3) NOT NULL,
    "days" INTEGER NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "recipients" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PolicyExpiryReminder_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "PolicyExpiryReminder_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "PolicyExpiryReminder_kind_check" CHECK ("policyKind" IN ('patch_policy', 'patch_series', 'automation_policy')),
    CONSTRAINT "PolicyExpiryReminder_reason_check" CHECK ("reason" IN ('expiry', 'review')),
    CONSTRAINT "PolicyExpiryReminder_days_check" CHECK ("days" IN (14, 3, 1)),
    CONSTRAINT "PolicyExpiryReminder_recipients_check" CHECK ("recipients" BETWEEN 0 AND 1000)
);
CREATE UNIQUE INDEX "PolicyExpiryReminder_policyKind_policyId_reason_dueAt_days_key" ON "PolicyExpiryReminder"("policyKind", "policyId", "reason", "dueAt", "days");
CREATE INDEX "PolicyExpiryReminder_customerId_createdAt_idx" ON "PolicyExpiryReminder"("customerId", "createdAt");

-- A claim is a record: never changed.
CREATE OR REPLACE FUNCTION policy_expiry_reminder_no_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'PolicyExpiryReminder rows are never changed';
END $$;
CREATE TRIGGER "PolicyExpiryReminder_no_update" BEFORE UPDATE ON "PolicyExpiryReminder" FOR EACH ROW EXECUTE FUNCTION policy_expiry_reminder_no_update();
