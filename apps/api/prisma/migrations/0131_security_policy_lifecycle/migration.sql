-- 0.142 (Charter; §134; docs/security-policies.md): scheduled start and
-- expiry of security policy assignments (sec.policy-schedule). Audit mode is
-- unchanged: a policy still reports and changes nothing on any device.
--
-- An assignment may name when it starts ("startsAt", null: when it was
-- added) and when it ends ("endsAt", null: until someone removes it).
-- Whether it is in force is decided from those dates on every read
-- (security-center/policy-schedule.ts inForce); the schedule sweep
-- (SecurityPolicyScheduleService, SECURITY_POLICY_SWEEP=off stops it)
-- records the moment each one started ("startedAt") and ends an expired one
-- ("endReason" 'expired', "endedAt" = "endsAt", no person), each by one
-- conditional write with its audit row. Nothing is deleted: an expired
-- assignment stays in the policy's history exactly as a removed one does.
--
-- The 0118 end-only trigger is replaced by one that allows exactly three
-- changes of an open assignment, each once: recording its start (after
-- "startsAt"), removing it (a person, 'removed') and expiring it (after
-- "endsAt", at "endsAt", nobody). Every other column stays as inserted.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ASSIGNMENT_STARTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ASSIGNMENT_EXPIRED';

-- The trigger would refuse the backfill below; it is made again further down.
DROP TRIGGER security_policy_assignment_end_only ON "SecurityPolicyAssignment";

ALTER TABLE "SecurityPolicyAssignment"
  ADD COLUMN "startsAt" TIMESTAMP(3),
  ADD COLUMN "endsAt" TIMESTAMP(3),
  ADD COLUMN "startedAt" TIMESTAMP(3),
  ADD COLUMN "endReason" TEXT;

-- Every assignment made before 0.142 took effect when it was added, and every
-- ended one was removed by a person.
UPDATE "SecurityPolicyAssignment" SET "startedAt" = "createdAt";
UPDATE "SecurityPolicyAssignment" SET "endReason" = 'removed' WHERE "endedAt" IS NOT NULL;

ALTER TABLE "SecurityPolicyAssignment" DROP CONSTRAINT "SecurityPolicyAssignment_ended_check";
ALTER TABLE "SecurityPolicyAssignment"
  -- policy-schedule.ts END_REASONS. Ending is all-or-nothing: removed names the
  -- person, expired names nobody and ends exactly at "endsAt".
  ADD CONSTRAINT "SecurityPolicyAssignment_ended_check" CHECK (
    ("endedAt" IS NULL AND "endReason" IS NULL AND "endedById" IS NULL)
    OR ("endReason" = 'removed' AND "endedAt" IS NOT NULL AND "endedById" IS NOT NULL)
    OR ("endReason" = 'expired' AND "endedAt" IS NOT NULL AND "endedById" IS NULL AND "endsAt" IS NOT NULL AND "endedAt" = "endsAt")
  ),
  -- policy-schedule.ts SCHEDULE_AHEAD_MAX_DAYS: a start at most a year after the assignment was made.
  ADD CONSTRAINT "SecurityPolicyAssignment_starts_check" CHECK ("startsAt" IS NULL OR "startsAt" <= "createdAt" + interval '365 days'),
  -- SCHEDULE_SPAN_MIN_MS and SCHEDULE_SPAN_MAX_DAYS: at least an hour, at most a year, from the start.
  ADD CONSTRAINT "SecurityPolicyAssignment_ends_check" CHECK (
    "endsAt" IS NULL OR ("endsAt" >= COALESCE("startsAt", "createdAt") + interval '1 hour' AND "endsAt" <= COALESCE("startsAt", "createdAt") + interval '365 days')
  ),
  -- An assignment with no scheduled start took effect when it was added; a
  -- scheduled one is recorded as started only at or after its start.
  ADD CONSTRAINT "SecurityPolicyAssignment_started_check" CHECK (
    ("startsAt" IS NULL AND "startedAt" IS NOT NULL) OR ("startsAt" IS NOT NULL AND ("startedAt" IS NULL OR "startedAt" >= "startsAt"))
  );

-- The schedule sweep's two reads.
CREATE INDEX "SecurityPolicyAssignment_startsAt_idx" ON "SecurityPolicyAssignment"("startsAt") WHERE "endedAt" IS NULL AND "startedAt" IS NULL;
CREATE INDEX "SecurityPolicyAssignment_endsAt_idx" ON "SecurityPolicyAssignment"("endsAt") WHERE "endedAt" IS NULL AND "endsAt" IS NOT NULL;

-- 0118's rule, widened by exactly the start and the expiry. It is deleted
-- only with its policy or its customer, as before.
CREATE OR REPLACE FUNCTION security_policy_assignment_end_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF EXISTS (SELECT 1 FROM "SecurityPolicy" p WHERE p.id = OLD."policyId")
       AND (OLD."customerId" IS NULL OR EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId")) THEN
      RAISE EXCEPTION 'SecurityPolicyAssignment: an assignment is ended, never deleted' USING ERRCODE = 'check_violation';
    END IF;
    RETURN OLD;
  END IF;
  IF OLD."endedAt" IS NOT NULL THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: an ended assignment does not change' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" OR NEW."policyId" IS DISTINCT FROM OLD."policyId"
     OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."scopeKind" IS DISTINCT FROM OLD."scopeKind" OR NEW."siteId" IS DISTINCT FROM OLD."siteId"
     OR NEW."groupId" IS DISTINCT FROM OLD."groupId" OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId"
     OR NEW."value" IS DISTINCT FROM OLD."value" OR NEW."exclude" IS DISTINCT FROM OLD."exclude"
     OR NEW."createdById" IS DISTINCT FROM OLD."createdById" OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt"
     OR NEW."startsAt" IS DISTINCT FROM OLD."startsAt" OR NEW."endsAt" IS DISTINCT FROM OLD."endsAt" THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: an assignment is only started, removed or expired, never edited' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."endedAt" IS NULL THEN
    -- Recording the start: once, only a scheduled one, only once its start has come.
    IF OLD."startedAt" IS NOT NULL OR NEW."startedAt" IS NULL OR OLD."startsAt" IS NULL OR OLD."startsAt" > now() OR NEW."startedAt" > now() THEN
      RAISE EXCEPTION 'SecurityPolicyAssignment: only a scheduled assignment whose start has come is recorded as started, once' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW."startedAt" IS DISTINCT FROM OLD."startedAt" THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: ending an assignment does not change its start' USING ERRCODE = 'check_violation';
  END IF;
  -- Expiring: only once its end has come (the CHECK puts it exactly at "endsAt").
  IF NEW."endReason" = 'expired' AND OLD."endsAt" > now() THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: an assignment expires only once its end has come' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_assignment_end_only BEFORE UPDATE OR DELETE ON "SecurityPolicyAssignment"
  FOR EACH ROW EXECUTE FUNCTION security_policy_assignment_end_only();
