-- 0.128: management authority and policy drift, audit only
-- (sec.policy-authority, sec.policy-drift, §121; design
-- docs/security-center-design.md §3.5–3.6; the rules in words:
-- docs/security-policies.md and docs/security-findings.md).
--
-- Nothing here changes a device. A finding records who manages its setting
-- on the device (read from the presence of Group Policy and MDM values, or
-- Defender's own word), and a drift row records that one policy's
-- compliance on one device changed. Neither raises an alert or sends
-- anything.

-- ── Authority on a finding ──────────────────────────────────────────────────
-- Written only by SecurityFindingsService (§114's one writer). Not part of
-- the judgement, its basis or its fingerprint, so no fingerprint moves and
-- no exception re-opens. Every existing row starts unknown, never "none".
ALTER TABLE "EndpointSecurityFinding" ADD COLUMN "authority" TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE "EndpointSecurityFinding" ADD COLUMN "authorityCheckedAt" TIMESTAMP(3);
-- controls.ts AUTHORITIES, in order. There is no 'rem0te': Rem0te sets nothing.
ALTER TABLE "EndpointSecurityFinding" ADD CONSTRAINT "EndpointSecurityFinding_authority_check"
    CHECK ("authority" IN ('none', 'group_policy', 'mdm', 'configmgr', 'defender_portal', 'unknown'));
-- Only unknown may have no reading time.
ALTER TABLE "EndpointSecurityFinding" ADD CONSTRAINT "EndpointSecurityFinding_authority_at_check"
    CHECK ("authority" = 'unknown' OR "authorityCheckedAt" IS NOT NULL);

-- ── Drift ───────────────────────────────────────────────────────────────────
CREATE TABLE "SecurityPolicyDrift" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "policyId" TEXT NOT NULL,
    "revision" INTEGER NOT NULL,
    "fromState" TEXT,
    "toState" TEXT NOT NULL,
    "previousId" TEXT,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SecurityPolicyDrift_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityPolicyDrift_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityPolicyDrift_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "SecurityPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- policies.ts DRIFT_STATES, in order (both columns).
    CONSTRAINT "SecurityPolicyDrift_to_check" CHECK ("toState" IN ('conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement', 'not_covered')),
    CONSTRAINT "SecurityPolicyDrift_from_check" CHECK ("fromState" IS NULL OR "fromState" IN ('conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement', 'not_covered')),
    -- A row is a change: never the same state again.
    CONSTRAINT "SecurityPolicyDrift_change_check" CHECK ("fromState" IS DISTINCT FROM "toState"),
    -- The first row of a history follows none and comes from none; every later one follows the row before it.
    CONSTRAINT "SecurityPolicyDrift_chain_check" CHECK (("previousId" IS NULL) = ("fromState" IS NULL)),
    -- policies.ts driftChange: a policy that never reached a device starts no history.
    CONSTRAINT "SecurityPolicyDrift_first_check" CHECK ("fromState" IS NOT NULL OR "toState" <> 'not_covered'),
    CONSTRAINT "SecurityPolicyDrift_revision_check" CHECK ("revision" BETWEEN 1 AND 100000)
);
-- Each row is followed at most once, so two sweepers cannot both continue one history.
CREATE UNIQUE INDEX "SecurityPolicyDrift_previousId_key" ON "SecurityPolicyDrift"("previousId");
-- And each device and policy has one first row.
CREATE UNIQUE INDEX "SecurityPolicyDrift_first_key" ON "SecurityPolicyDrift"("endpointId", "policyId") WHERE "previousId" IS NULL;
CREATE INDEX "SecurityPolicyDrift_endpointId_policyId_at_idx" ON "SecurityPolicyDrift"("endpointId", "policyId", "at");
CREATE INDEX "SecurityPolicyDrift_policyId_at_idx" ON "SecurityPolicyDrift"("policyId", "at");

-- A drift row belongs to its computer's own business and tenant (the 0113
-- function, which names the table in its message)...
CREATE TRIGGER security_policy_drift_same_business BEFORE INSERT ON "SecurityPolicyDrift"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- ...and to a policy of that business or a global one, following a row of
-- the same device and policy.
CREATE FUNCTION security_policy_drift_same_policy() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "SecurityPolicy" p WHERE p.id = NEW."policyId" AND (p."customerId" IS NULL OR p."customerId" = NEW."customerId")) THEN
    RAISE EXCEPTION 'SecurityPolicyDrift: policy % is neither global nor a policy of business %', NEW."policyId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."previousId" IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM "SecurityPolicyDrift" d WHERE d.id = NEW."previousId" AND d."endpointId" = NEW."endpointId" AND d."policyId" = NEW."policyId" AND d."toState" = NEW."fromState"
  ) THEN
    RAISE EXCEPTION 'SecurityPolicyDrift: a row follows the last state of the same device and policy' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_drift_same_policy BEFORE INSERT ON "SecurityPolicyDrift"
  FOR EACH ROW EXECUTE FUNCTION security_policy_drift_same_policy();

-- History is never edited. Rows go only with their computer, their policy
-- (that is, its customer) or a move of the computer (below).
CREATE FUNCTION security_policy_drift_no_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SecurityPolicyDrift: drift history is never edited' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_policy_drift_no_update BEFORE UPDATE ON "SecurityPolicyDrift"
  FOR EACH ROW EXECUTE FUNCTION security_policy_drift_no_update();

-- A computer that changes business (or tenant, or returns to the unassigned
-- pool) leaves its drift history behind, as it leaves its findings (0113)
-- and its scores (0114).
CREATE FUNCTION security_policy_drift_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "SecurityPolicyDrift" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_drift_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION security_policy_drift_forget_on_move();
