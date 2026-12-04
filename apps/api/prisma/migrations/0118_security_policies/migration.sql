-- 0.127: security policies in audit mode (sec.policy-engine, §120; design
-- docs/security-center-design.md §3.5; the rules in words:
-- docs/security-policies.md).
--
-- A security policy is a named set of control settings, for one business or
-- (a Platform Admin's) every business. Each save is a new, immutable
-- revision. Assignments say where a policy applies, or with "exclude" where
-- it does not. The console reports whether each device meets the settings
-- that apply to it; nothing is ever sent to a device.
--
-- **Audit mode only.** "mode" is CHECKed to 'audit', the one value of
-- security-center/policies.ts POLICY_MODES: enforcement waits for owner
-- decision D3 (sec.enforcement), and the database refuses it too.
--
-- Written only by SecurityPoliciesService. A policy is never edited; a
-- revision is never edited or deleted; an assignment is only ended, once.
-- The triggers below refuse anything else. A customer's deletion takes its
-- policies, their revisions and its assignments with it, as it takes
-- everything else of the customer's; nothing else deletes one.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_REVISED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_ASSIGNED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_UNASSIGNED';

CREATE TABLE "SecurityPolicy" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT,
    "name" TEXT NOT NULL,
    "mode" TEXT NOT NULL DEFAULT 'audit',
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SecurityPolicy_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- policies.ts POLICY_MODES: audit only. Enforce is not a mode in 0.127 (D3).
    CONSTRAINT "SecurityPolicy_mode_check" CHECK ("mode" IN ('audit')),
    -- policies.ts NAME_MIN / NAME_MAX, one line.
    CONSTRAINT "SecurityPolicy_name_check" CHECK (char_length(btrim("name")) BETWEEN 3 AND 80 AND "name" !~ '[\r\n\t]'),
    -- A global policy (no business) has no tenant; a business's has its tenant.
    CONSTRAINT "SecurityPolicy_tenant_check" CHECK (("customerId" IS NULL) = ("tenantId" IS NULL))
);
-- One name per business (and one among global policies), whatever its case.
CREATE UNIQUE INDEX "SecurityPolicy_name_key" ON "SecurityPolicy"(COALESCE("customerId", ''), lower(btrim("name")));
CREATE INDEX "SecurityPolicy_customerId_idx" ON "SecurityPolicy"("customerId");

CREATE TABLE "SecurityPolicyRevision" (
    "id" TEXT NOT NULL,
    "policyId" TEXT NOT NULL,
    "number" INTEGER NOT NULL,
    "document" JSONB NOT NULL,
    "digest" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SecurityPolicyRevision_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityPolicyRevision_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "SecurityPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityPolicyRevision_number_check" CHECK ("number" BETWEEN 1 AND 100000),
    -- policies.ts digestOf: sha256, hex.
    CONSTRAINT "SecurityPolicyRevision_digest_check" CHECK ("digest" ~ '^[0-9a-f]{64}$'),
    -- policies.ts REVISION_SCHEMA and parseRevision's shape: an object with schema 1 and a non-empty settings array.
    CONSTRAINT "SecurityPolicyRevision_document_check" CHECK (
        jsonb_typeof("document") = 'object' AND "document"->'schema' = '1'::jsonb
        AND jsonb_typeof("document"->'settings') = 'array' AND jsonb_array_length("document"->'settings') >= 1
    ),
    -- policies.ts REASON_MIN / REASON_MAX.
    CONSTRAINT "SecurityPolicyRevision_reason_check" CHECK (char_length(btrim("reason")) BETWEEN 3 AND 500)
);
CREATE UNIQUE INDEX "SecurityPolicyRevision_policyId_number_key" ON "SecurityPolicyRevision"("policyId", "number");

CREATE TABLE "SecurityPolicyAssignment" (
    "id" TEXT NOT NULL,
    "policyId" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT,
    "scopeKind" TEXT NOT NULL,
    "siteId" TEXT,
    "groupId" TEXT,
    "endpointId" TEXT,
    "value" TEXT,
    "exclude" BOOLEAN NOT NULL DEFAULT false,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "endedAt" TIMESTAMP(3),
    "endedById" TEXT,
    CONSTRAINT "SecurityPolicyAssignment_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityPolicyAssignment_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "SecurityPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityPolicyAssignment_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- policies.ts ASSIGNMENT_SCOPES, in order.
    CONSTRAINT "SecurityPolicyAssignment_scope_kind_check" CHECK ("scopeKind" IN ('global', 'customer', 'site', 'group', 'os', 'deviceType', 'endpoint')),
    -- Exactly the target its kind names. An OS or device type may name a business, or (for a global policy) none.
    CONSTRAINT "SecurityPolicyAssignment_scope_check" CHECK (
        ("scopeKind" = 'global' AND "customerId" IS NULL AND "siteId" IS NULL AND "groupId" IS NULL AND "endpointId" IS NULL AND "value" IS NULL)
        OR ("scopeKind" = 'customer' AND "customerId" IS NOT NULL AND "siteId" IS NULL AND "groupId" IS NULL AND "endpointId" IS NULL AND "value" IS NULL)
        OR ("scopeKind" = 'site' AND "customerId" IS NOT NULL AND "siteId" IS NOT NULL AND "groupId" IS NULL AND "endpointId" IS NULL AND "value" IS NULL)
        OR ("scopeKind" = 'group' AND "customerId" IS NOT NULL AND "groupId" IS NOT NULL AND "siteId" IS NULL AND "endpointId" IS NULL AND "value" IS NULL)
        OR ("scopeKind" = 'endpoint' AND "customerId" IS NOT NULL AND "endpointId" IS NOT NULL AND "siteId" IS NULL AND "groupId" IS NULL AND "value" IS NULL)
        -- policies.ts OS_VALUES.
        OR ("scopeKind" = 'os' AND "value" IN ('windows', 'macos', 'linux') AND "siteId" IS NULL AND "groupId" IS NULL AND "endpointId" IS NULL)
        -- policies.ts DEVICE_TYPES: the device classes without UNKNOWN.
        OR ("scopeKind" = 'deviceType' AND "value" IN ('workstation', 'server', 'domain_controller', 'hypervisor', 'backup_server', 'rmm_host') AND "siteId" IS NULL AND "groupId" IS NULL AND "endpointId" IS NULL)
    ),
    CONSTRAINT "SecurityPolicyAssignment_tenant_check" CHECK (("customerId" IS NULL) = ("tenantId" IS NULL)),
    -- Ending is all-or-nothing, and names who ended it.
    CONSTRAINT "SecurityPolicyAssignment_ended_check" CHECK (("endedAt" IS NULL) = ("endedById" IS NULL))
);
CREATE INDEX "SecurityPolicyAssignment_policyId_idx" ON "SecurityPolicyAssignment"("policyId");
CREATE INDEX "SecurityPolicyAssignment_customerId_endedAt_idx" ON "SecurityPolicyAssignment"("customerId", "endedAt");
-- One open assignment per policy and target (an inclusion and an exclusion of the same target cannot both stand).
CREATE UNIQUE INDEX "SecurityPolicyAssignment_open_key" ON "SecurityPolicyAssignment"(
    "policyId", "scopeKind", COALESCE("customerId", ''), COALESCE("siteId", ''), COALESCE("groupId", ''), COALESCE("endpointId", ''), COALESCE("value", '')
) WHERE "endedAt" IS NULL;

-- A business's policy belongs to its business and tenant; a global one to none.
CREATE FUNCTION security_policy_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = NEW."customerId" AND c."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'SecurityPolicy: customer % is not in tenant %', NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_same_business BEFORE INSERT ON "SecurityPolicy"
  FOR EACH ROW EXECUTE FUNCTION security_policy_same_business();

-- A policy is never edited (its settings live in revisions, its places in
-- assignments), and is deleted only with its customer.
CREATE FUNCTION security_policy_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'SecurityPolicy: a policy is never edited; save a new revision' USING ERRCODE = 'check_violation';
  END IF;
  IF OLD."customerId" IS NULL OR EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RAISE EXCEPTION 'SecurityPolicy: a policy is never deleted' USING ERRCODE = 'check_violation';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER security_policy_immutable BEFORE UPDATE OR DELETE ON "SecurityPolicy"
  FOR EACH ROW EXECUTE FUNCTION security_policy_immutable();

-- A revision is never edited, and is deleted only with its policy (that is,
-- with the policy's customer).
CREATE FUNCTION security_policy_revision_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'SecurityPolicyRevision: a revision is never edited' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM "SecurityPolicy" p WHERE p.id = OLD."policyId") THEN
    RAISE EXCEPTION 'SecurityPolicyRevision: a revision is never deleted' USING ERRCODE = 'check_violation';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER security_policy_revision_immutable BEFORE UPDATE OR DELETE ON "SecurityPolicyRevision"
  FOR EACH ROW EXECUTE FUNCTION security_policy_revision_immutable();

-- An assignment stays inside its policy's business: a business's policy is
-- assigned only in that business, never globally; a target (site, group,
-- computer) is the named business's, in its tenant.
CREATE FUNCTION security_policy_assignment_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  owner TEXT;
BEGIN
  SELECT p."customerId" INTO owner FROM "SecurityPolicy" p WHERE p.id = NEW."policyId";
  IF owner IS NOT NULL AND NEW."customerId" IS DISTINCT FROM owner THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: policy % belongs to business %, not %', NEW."policyId", owner, NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."customerId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = NEW."customerId" AND c."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: customer % is not in tenant %', NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scopeKind" = 'site' AND NOT EXISTS (SELECT 1 FROM "Site" s WHERE s.id = NEW."siteId" AND s."customerId" = NEW."customerId") THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: site % is not a site of business %', NEW."siteId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scopeKind" = 'group' AND NOT EXISTS (
    SELECT 1 FROM "EndpointGroup" g WHERE g.id = NEW."groupId" AND g."customerId" = NEW."customerId" AND g."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: group % is not a group of business %', NEW."groupId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scopeKind" = 'endpoint' AND NOT EXISTS (
    SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId" AND e."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: computer % is not a computer of business %', NEW."endpointId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_assignment_same_business BEFORE INSERT ON "SecurityPolicyAssignment"
  FOR EACH ROW EXECUTE FUNCTION security_policy_assignment_same_business();

-- The only change is ending an open assignment, once. It is deleted only
-- with its policy or its customer.
CREATE FUNCTION security_policy_assignment_end_only() RETURNS trigger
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
  IF NEW."endedAt" IS NULL
     OR NEW."id" IS DISTINCT FROM OLD."id" OR NEW."policyId" IS DISTINCT FROM OLD."policyId"
     OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."scopeKind" IS DISTINCT FROM OLD."scopeKind" OR NEW."siteId" IS DISTINCT FROM OLD."siteId"
     OR NEW."groupId" IS DISTINCT FROM OLD."groupId" OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId"
     OR NEW."value" IS DISTINCT FROM OLD."value" OR NEW."exclude" IS DISTINCT FROM OLD."exclude"
     OR NEW."createdById" IS DISTINCT FROM OLD."createdById" OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt" THEN
    RAISE EXCEPTION 'SecurityPolicyAssignment: an assignment is only ended, never edited' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_policy_assignment_end_only BEFORE UPDATE OR DELETE ON "SecurityPolicyAssignment"
  FOR EACH ROW EXECUTE FUNCTION security_policy_assignment_end_only();
