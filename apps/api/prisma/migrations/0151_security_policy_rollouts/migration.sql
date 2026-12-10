-- 0.170 (§160; docs/security-policies.md "Rolling out a change"): security
-- policy rollouts in audit mode (sec.policy-rollout). A rollout is a reviewed
-- change to one security policy: a new revision, or a new assignment,
-- optionally to a pilot device group first. It keeps the change, the
-- proposal's reason, the predicted effect on every device it could reach,
-- and who proposed, approved, widened and rolled it back. Audit mode is
-- unchanged: nothing is sent to any device, and approval and rollout are
-- audit trails, never enforcement (owner decision D3, sec.enforcement).
--
-- Only SecurityPolicyRolloutsService writes the table. A row is never
-- deleted while its policy and customer exist, and changes only by the
-- moves policy-rollout.ts names: pending -> applied, rejected or cancelled;
-- applied -> rolled_back; a staged rollout's pilot -> full. Everything
-- recorded at the proposal stays as it was.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ROLLOUT_PROPOSED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ROLLOUT_APPROVED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ROLLOUT_DECLINED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ROLLOUT_WIDENED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ROLLOUT_ROLLED_BACK';

CREATE TABLE "SecurityPolicyRollout" (
  "id" TEXT NOT NULL,
  "policyId" TEXT NOT NULL,
  "tenantId" TEXT,
  "customerId" TEXT,
  "kind" TEXT NOT NULL,
  "change" JSONB NOT NULL,
  "pilotGroupId" TEXT,
  "rollbackOfId" TEXT,
  "reason" TEXT NOT NULL,
  "baseRevision" INTEGER NOT NULL,
  "baseDigest" TEXT,
  "prediction" JSONB NOT NULL,
  "needsApproval" BOOLEAN NOT NULL,
  "state" TEXT NOT NULL,
  "stage" TEXT,
  "proposedById" TEXT NOT NULL,
  "proposedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "decidedById" TEXT,
  "decidedAt" TIMESTAMP(3),
  "appliedAt" TIMESTAMP(3),
  "revisionNumber" INTEGER,
  "pilotAssignmentId" TEXT,
  "assignmentId" TEXT,
  "widenedAt" TIMESTAMP(3),
  "widenedById" TEXT,
  "rolledBackAt" TIMESTAMP(3),
  "rolledBackById" TEXT,
  CONSTRAINT "SecurityPolicyRollout_pkey" PRIMARY KEY ("id"),
  -- policy-rollout.ts ROLLOUT_KINDS, ROLLOUT_STATES and ROLLOUT_STAGES, in order.
  CONSTRAINT "SecurityPolicyRollout_kind_check" CHECK ("kind" IN ('revision', 'assignment')),
  CONSTRAINT "SecurityPolicyRollout_state_check" CHECK ("state" IN ('pending_approval', 'applied', 'rejected', 'cancelled', 'rolled_back')),
  CONSTRAINT "SecurityPolicyRollout_stage_check" CHECK ("stage" IS NULL OR ("stage" IN ('pilot', 'full') AND "kind" = 'assignment' AND "pilotGroupId" IS NOT NULL)),
  -- policies.ts cleanReason: 3 to 500 characters.
  CONSTRAINT "SecurityPolicyRollout_reason_check" CHECK (char_length(btrim("reason")) BETWEEN 3 AND 500),
  -- ROLLOUT_PENDING_DAYS: a proposal waits seven days.
  CONSTRAINT "SecurityPolicyRollout_expires_check" CHECK ("expiresAt" = "proposedAt" + interval '7 days'),
  CONSTRAINT "SecurityPolicyRollout_pilot_check" CHECK ("pilotGroupId" IS NULL OR "kind" = 'assignment'),
  CONSTRAINT "SecurityPolicyRollout_rollback_of_check" CHECK ("rollbackOfId" IS NULL OR "kind" = 'revision'),
  -- A second person: a rollout that needs approval is applied only by
  -- someone other than its proposer; one that does not is applied at once,
  -- decided by nobody. A rejection is someone else's, a withdrawal the
  -- proposer's.
  CONSTRAINT "SecurityPolicyRollout_decision_check" CHECK (
    ("state" = 'pending_approval' AND "decidedById" IS NULL AND "decidedAt" IS NULL AND "appliedAt" IS NULL)
    OR ("state" IN ('applied', 'rolled_back') AND "appliedAt" IS NOT NULL AND (
         ("needsApproval" AND "decidedById" IS NOT NULL AND "decidedAt" IS NOT NULL AND "decidedById" <> "proposedById")
         OR (NOT "needsApproval" AND "decidedById" IS NULL AND "decidedAt" IS NULL)))
    OR ("state" = 'rejected' AND "decidedById" IS NOT NULL AND "decidedAt" IS NOT NULL AND "decidedById" <> "proposedById" AND "appliedAt" IS NULL)
    OR ("state" = 'cancelled' AND "decidedById" = "proposedById" AND "decidedAt" IS NOT NULL AND "appliedAt" IS NULL)
  ),
  -- What an applied rollout wrote: a revision number, or an assignment (a
  -- staged one's pilot first).
  CONSTRAINT "SecurityPolicyRollout_applied_check" CHECK (
    "appliedAt" IS NULL
    OR ("kind" = 'revision' AND "revisionNumber" IS NOT NULL AND "stage" IS NULL)
    OR ("kind" = 'assignment' AND "pilotGroupId" IS NULL AND "assignmentId" IS NOT NULL AND "stage" IS NULL)
    OR ("kind" = 'assignment' AND "pilotGroupId" IS NOT NULL AND "pilotAssignmentId" IS NOT NULL AND "stage" IS NOT NULL
        AND (("stage" = 'pilot' AND "assignmentId" IS NULL AND "widenedAt" IS NULL)
          OR ("stage" = 'full' AND "assignmentId" IS NOT NULL AND "widenedAt" IS NOT NULL AND "widenedById" IS NOT NULL)))
  ),
  CONSTRAINT "SecurityPolicyRollout_rolled_back_check" CHECK (("state" = 'rolled_back') = ("rolledBackAt" IS NOT NULL AND "rolledBackById" IS NOT NULL))
);

ALTER TABLE "SecurityPolicyRollout" ADD CONSTRAINT "SecurityPolicyRollout_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "SecurityPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "SecurityPolicyRollout" ADD CONSTRAINT "SecurityPolicyRollout_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
CREATE INDEX "SecurityPolicyRollout_policyId_proposedAt_idx" ON "SecurityPolicyRollout"("policyId", "proposedAt");
CREATE INDEX "SecurityPolicyRollout_customerId_state_idx" ON "SecurityPolicyRollout"("customerId", "state");

-- A rollout is in its policy's business: a customer's policy only in that
-- customer; a global policy in the customer its assignment names, or none.
CREATE OR REPLACE FUNCTION security_policy_rollout_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE pc TEXT;
BEGIN
  SELECT "customerId" INTO pc FROM "SecurityPolicy" WHERE id = NEW."policyId";
  IF pc IS NOT NULL AND NEW."customerId" IS DISTINCT FROM pc THEN
    RAISE EXCEPTION 'SecurityPolicyRollout: a rollout is in its policy''s customer' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."state" <> 'pending_approval' THEN
    RAISE EXCEPTION 'SecurityPolicyRollout: a rollout starts pending' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_rollout_same_business BEFORE INSERT ON "SecurityPolicyRollout"
  FOR EACH ROW EXECUTE FUNCTION security_policy_rollout_same_business();

-- Only the moves the service makes; what was proposed never changes, and a
-- row is deleted only with its policy or customer.
CREATE OR REPLACE FUNCTION security_policy_rollout_moves() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF EXISTS (SELECT 1 FROM "SecurityPolicy" p WHERE p.id = OLD."policyId")
       AND (OLD."customerId" IS NULL OR EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId")) THEN
      RAISE EXCEPTION 'SecurityPolicyRollout: a rollout is history, never deleted' USING ERRCODE = 'check_violation';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" OR NEW."policyId" IS DISTINCT FROM OLD."policyId"
     OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."kind" IS DISTINCT FROM OLD."kind" OR NEW."change" IS DISTINCT FROM OLD."change"
     OR NEW."pilotGroupId" IS DISTINCT FROM OLD."pilotGroupId" OR NEW."rollbackOfId" IS DISTINCT FROM OLD."rollbackOfId"
     OR NEW."reason" IS DISTINCT FROM OLD."reason" OR NEW."baseRevision" IS DISTINCT FROM OLD."baseRevision"
     OR NEW."baseDigest" IS DISTINCT FROM OLD."baseDigest" OR NEW."prediction" IS DISTINCT FROM OLD."prediction"
     OR NEW."needsApproval" IS DISTINCT FROM OLD."needsApproval" OR NEW."proposedById" IS DISTINCT FROM OLD."proposedById"
     OR NEW."proposedAt" IS DISTINCT FROM OLD."proposedAt" OR NEW."expiresAt" IS DISTINCT FROM OLD."expiresAt" THEN
    RAISE EXCEPTION 'SecurityPolicyRollout: what was proposed never changes' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD."state" IN ('rejected', 'cancelled', 'rolled_back') THEN
    RAISE EXCEPTION 'SecurityPolicyRollout: a declined or rolled back rollout does not change' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD."state" = 'pending_approval' THEN
    IF NEW."state" NOT IN ('applied', 'rejected', 'cancelled') THEN
      RAISE EXCEPTION 'SecurityPolicyRollout: a pending rollout is applied, rejected or withdrawn' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  -- Applied: what was decided and written stays; it is widened (pilot to full, once) or rolled back.
  IF NEW."decidedById" IS DISTINCT FROM OLD."decidedById" OR NEW."decidedAt" IS DISTINCT FROM OLD."decidedAt"
     OR NEW."appliedAt" IS DISTINCT FROM OLD."appliedAt" OR NEW."revisionNumber" IS DISTINCT FROM OLD."revisionNumber"
     OR NEW."pilotAssignmentId" IS DISTINCT FROM OLD."pilotAssignmentId" THEN
    RAISE EXCEPTION 'SecurityPolicyRollout: an applied rollout keeps its decision and what it wrote' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."state" = 'applied' THEN
    IF NOT (OLD."stage" = 'pilot' AND NEW."stage" = 'full') THEN
      RAISE EXCEPTION 'SecurityPolicyRollout: an applied rollout is only widened from its pilot, once' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW."state" <> 'rolled_back' OR NEW."stage" IS DISTINCT FROM OLD."stage" OR NEW."assignmentId" IS DISTINCT FROM OLD."assignmentId"
     OR NEW."widenedAt" IS DISTINCT FROM OLD."widenedAt" THEN
    RAISE EXCEPTION 'SecurityPolicyRollout: an applied rollout is rolled back as it stands' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_rollout_moves BEFORE UPDATE OR DELETE ON "SecurityPolicyRollout"
  FOR EACH ROW EXECUTE FUNCTION security_policy_rollout_moves();
