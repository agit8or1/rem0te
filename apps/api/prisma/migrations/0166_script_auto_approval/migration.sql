-- 0.197 (owner's decision, 2026-12-13): scripts are approved automatically
-- when saved, flagged by anyone who can see them, and edited or deleted only
-- by Platform Admins.
--
-- 1. "autoApproved": an approval nobody gave. It is recorded as exactly that,
--    never as an independent review: the approver is the fixed id
--    'rem0te-auto-approval' if and only if the flag is set, the flag is set
--    only by the IN_REVIEW -> APPROVED move, and it never changes afterwards.
--    The approval signer's own rule (passkey approvers, or direct mode) is
--    unchanged and still decides whether a script may run.

ALTER TABLE "ScriptVersion" ADD COLUMN "autoApproved" BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE "ScriptVersion" ADD CONSTRAINT "ScriptVersion_auto_approved_by_system" CHECK (
    "autoApproved" = ("decidedById" IS NOT DISTINCT FROM 'rem0te-auto-approval')
);
ALTER TABLE "ScriptVersion" ADD CONSTRAINT "ScriptVersion_auto_approved_is_approved" CHECK (
    NOT "autoApproved" OR ("status" = 'APPROVED' AND NOT "selfReviewed")
);

CREATE OR REPLACE FUNCTION rem0te_script_version_auto_approval_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW."autoApproved" THEN
      RAISE EXCEPTION 'rem0te: a script version is not written as approved' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW."autoApproved" IS DISTINCT FROM OLD."autoApproved"
     AND NOT (OLD."status" = 'IN_REVIEW' AND NEW."status" = 'APPROVED' AND NOT OLD."autoApproved") THEN
    RAISE EXCEPTION 'rem0te: script version % automatic approval is recorded only by the approval itself', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER "ScriptVersion_auto_approval" BEFORE INSERT OR UPDATE ON "ScriptVersion"
  FOR EACH ROW EXECUTE FUNCTION rem0te_script_version_auto_approval_guard();

-- 2. Deleting a script (Platform Admins). A script with run history must keep
--    its rows, so deletion is a one-way mark: written once with who and why,
--    never cleared. The name may change in the same write, to free it for a
--    new script; scope, business and author still never change.

ALTER TABLE "Script" ADD COLUMN "deletedAt" TIMESTAMP(3);
ALTER TABLE "Script" ADD COLUMN "deletedById" TEXT;
ALTER TABLE "Script" ADD COLUMN "deleteReason" TEXT;

-- A CHECK passes on NULL, so each length test says IS NOT NULL first.
ALTER TABLE "Script" ADD CONSTRAINT "Script_deletion_complete" CHECK (
    ("deletedAt" IS NULL AND "deletedById" IS NULL AND "deleteReason" IS NULL)
    OR ("deletedAt" IS NOT NULL AND "deletedById" IS NOT NULL AND "deleteReason" IS NOT NULL AND char_length("deleteReason") BETWEEN 3 AND 500)
);

CREATE OR REPLACE FUNCTION rem0te_script_guard() RETURNS trigger AS $$
BEGIN
  IF NEW."id" = OLD."id" AND NEW."scope" = OLD."scope"
     AND NEW."tenantId" IS NOT DISTINCT FROM OLD."tenantId"
     AND NEW."customerId" IS NOT DISTINCT FROM OLD."customerId"
     AND NEW."createdById" = OLD."createdById" AND NEW."createdAt" = OLD."createdAt"
     AND OLD."deletedAt" IS NULL AND NEW."deletedAt" IS NOT NULL THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'rem0te: script % cannot be changed', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
END $$ LANGUAGE plpgsql;

-- 3. Flags: anyone who can see a script may flag it, with a reason. A flag is
--    resolved by a Platform Admin, and deleted only with its script.

CREATE TABLE "ScriptFlag" (
    "id" TEXT NOT NULL,
    "scriptId" TEXT NOT NULL,
    "version" INTEGER,
    "flaggedById" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolvedAt" TIMESTAMP(3),
    "resolvedById" TEXT,
    "resolution" TEXT,
    CONSTRAINT "ScriptFlag_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ScriptFlag_reason_length" CHECK (char_length("reason") BETWEEN 3 AND 1000),
    CONSTRAINT "ScriptFlag_resolution_complete" CHECK (
        ("resolvedAt" IS NULL AND "resolvedById" IS NULL AND "resolution" IS NULL)
        OR ("resolvedAt" IS NOT NULL AND "resolvedById" IS NOT NULL AND "resolution" IS NOT NULL AND char_length("resolution") BETWEEN 3 AND 1000)
    )
);
CREATE INDEX "ScriptFlag_scriptId_resolvedAt_idx" ON "ScriptFlag"("scriptId", "resolvedAt");
ALTER TABLE "ScriptFlag" ADD CONSTRAINT "ScriptFlag_scriptId_fkey" FOREIGN KEY ("scriptId") REFERENCES "Script"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE OR REPLACE FUNCTION rem0te_script_flag_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    -- Only with its script (a business removed with its scripts); never on its own.
    IF EXISTS (SELECT 1 FROM "Script" WHERE "id" = OLD."scriptId") THEN
      RAISE EXCEPTION 'rem0te: script flag % is kept', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW."id" <> OLD."id" OR NEW."scriptId" <> OLD."scriptId" OR NEW."version" IS DISTINCT FROM OLD."version"
     OR NEW."flaggedById" <> OLD."flaggedById" OR NEW."reason" <> OLD."reason" OR NEW."createdAt" <> OLD."createdAt"
     OR OLD."resolvedAt" IS NOT NULL THEN
    RAISE EXCEPTION 'rem0te: script flag % is only resolved, once', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER "ScriptFlag_guard" BEFORE UPDATE OR DELETE ON "ScriptFlag"
  FOR EACH ROW EXECUTE FUNCTION rem0te_script_flag_guard();

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_VERSION_AUTO_APPROVED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_DELETED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_FLAGGED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_FLAG_RESOLVED';
