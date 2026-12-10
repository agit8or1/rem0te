-- 0.169: KB holds (patch.kb-hold, §159).
--
-- "Do not install KB5034441 on these computers until a date", with a reason.
-- One computer, a device group, a site, or a customer: never another
-- business. The portal's hold, like 0112's blackouts: the approval signer and
-- the agent know nothing of it. Written only by KbHoldService. Never edited
-- and never deleted while its customer exists: set, then ended once, either
-- revoked by a person or expired by the patch policy sweep.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'PATCH_KB_HOLD_SET';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'PATCH_KB_HOLD_ENDED';

CREATE TABLE "PatchKbHold" (
  "id" TEXT NOT NULL,
  "tenantId" TEXT NOT NULL,
  "customerId" TEXT NOT NULL,
  "scope" TEXT NOT NULL,
  "endpointId" TEXT,
  "groupId" TEXT,
  "siteId" TEXT,
  "kb" TEXT NOT NULL,
  "reason" TEXT NOT NULL,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdById" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "endedAt" TIMESTAMP(3),
  "endedById" TEXT,
  "endReason" TEXT,
  CONSTRAINT "PatchKbHold_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "PatchKbHold_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  -- kb-hold.ts HOLD_SCOPES, in order, and exactly one target for the scope.
  CONSTRAINT "PatchKbHold_scope_check" CHECK (
    ("scope" = 'endpoint' AND "endpointId" IS NOT NULL AND "groupId" IS NULL AND "siteId" IS NULL)
    OR ("scope" = 'group' AND "groupId" IS NOT NULL AND "endpointId" IS NULL AND "siteId" IS NULL)
    OR ("scope" = 'site' AND "siteId" IS NOT NULL AND "endpointId" IS NULL AND "groupId" IS NULL)
    OR ("scope" = 'customer' AND "endpointId" IS NULL AND "groupId" IS NULL AND "siteId" IS NULL)
  ),
  CONSTRAINT "PatchKbHold_scope_kind_check" CHECK ("scope" IN ('endpoint', 'group', 'site', 'customer')),
  -- references.ts KB_RE.
  CONSTRAINT "PatchKbHold_kb_check" CHECK ("kb" ~ '^KB[0-9]{4,10}$'),
  -- kb-hold.ts REASON_MIN / REASON_MAX.
  CONSTRAINT "PatchKbHold_reason_check" CHECK (char_length(btrim("reason")) BETWEEN 3 AND 500),
  -- kb-hold.ts EXPIRY_MIN_DAYS / EXPIRY_MAX_DAYS: a required expiry, 1 to 90 days after it was set.
  CONSTRAINT "PatchKbHold_expiry_check" CHECK ("expiresAt" >= "createdAt" + INTERVAL '1 day' AND "expiresAt" <= "createdAt" + INTERVAL '90 days'),
  -- Ending is all-or-nothing, with a reason from kb-hold.ts HOLD_END_REASONS, in order.
  -- Only a revocation names who ended it.
  CONSTRAINT "PatchKbHold_ended_check" CHECK (
    ("endedAt" IS NULL AND "endedById" IS NULL AND "endReason" IS NULL)
    OR ("endedAt" IS NOT NULL AND "endReason" IN ('revoked', 'expired')
        AND (("endReason" = 'revoked') = ("endedById" IS NOT NULL)))
  )
);
CREATE INDEX "PatchKbHold_customerId_kb_idx" ON "PatchKbHold"("customerId", "kb");
CREATE INDEX "PatchKbHold_endedAt_expiresAt_idx" ON "PatchKbHold"("endedAt", "expiresAt");
-- One open hold per KB and target.
CREATE UNIQUE INDEX "PatchKbHold_open_key" ON "PatchKbHold"("customerId", "kb", "scope", COALESCE("endpointId", ''), COALESCE("groupId", ''), COALESCE("siteId", '')) WHERE "endedAt" IS NULL;

-- The target belongs to the hold's own business and tenant: never another business.
CREATE FUNCTION patch_kb_hold_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = NEW."customerId" AND c."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'PatchKbHold: customer % is not in tenant %', NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scope" = 'endpoint' AND NOT EXISTS (
    SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId" AND e."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'PatchKbHold: computer % is not a computer of business %', NEW."endpointId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scope" = 'group' AND NOT EXISTS (
    SELECT 1 FROM "EndpointGroup" g WHERE g.id = NEW."groupId" AND g."customerId" = NEW."customerId" AND g."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'PatchKbHold: group % is not a group of business %', NEW."groupId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scope" = 'site' AND NOT EXISTS (
    SELECT 1 FROM "Site" s WHERE s.id = NEW."siteId" AND s."customerId" = NEW."customerId" AND s."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'PatchKbHold: site % is not a site of business %', NEW."siteId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER patch_kb_hold_same_business BEFORE INSERT ON "PatchKbHold"
  FOR EACH ROW EXECUTE FUNCTION patch_kb_hold_same_business();

-- The only change is ending an open hold, once.
CREATE FUNCTION patch_kb_hold_end_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."endedAt" IS NOT NULL THEN
    RAISE EXCEPTION 'PatchKbHold: an ended hold does not change' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."endedAt" IS NULL
     OR NEW."id" IS DISTINCT FROM OLD."id" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."scope" IS DISTINCT FROM OLD."scope" OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId" OR NEW."groupId" IS DISTINCT FROM OLD."groupId"
     OR NEW."siteId" IS DISTINCT FROM OLD."siteId" OR NEW."kb" IS DISTINCT FROM OLD."kb" OR NEW."reason" IS DISTINCT FROM OLD."reason"
     OR NEW."expiresAt" IS DISTINCT FROM OLD."expiresAt" OR NEW."createdById" IS DISTINCT FROM OLD."createdById"
     OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt" THEN
    RAISE EXCEPTION 'PatchKbHold: a hold is only ended, never edited' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER patch_kb_hold_end_only BEFORE UPDATE ON "PatchKbHold"
  FOR EACH ROW EXECUTE FUNCTION patch_kb_hold_end_only();

-- Never deleted while its customer exists (the customer's own deletion
-- cascades, by which time the customer row is gone).
CREATE FUNCTION patch_kb_hold_keep() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RAISE EXCEPTION 'PatchKbHold: a hold is kept as history while its customer exists' USING ERRCODE = 'check_violation';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER patch_kb_hold_keep BEFORE DELETE ON "PatchKbHold"
  FOR EACH ROW EXECUTE FUNCTION patch_kb_hold_keep();
