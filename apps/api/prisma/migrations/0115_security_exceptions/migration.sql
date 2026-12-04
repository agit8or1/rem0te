-- 0.124: security finding exceptions (sec.exceptions, §117; design
-- docs/security-center-design.md §3.3; the rules in words:
-- docs/security-exceptions.md).
--
-- An exception is an accepted risk on one security control, for one
-- computer, a device group or a whole customer. It carries a reason and a
-- required expiry (at most 365 days), and the fingerprint of the failing
-- finding it was granted against: it holds on a computer only while that
-- computer's finding still has exactly that fingerprint
-- (security-center/exceptions.ts). An excepted finding keeps its real
-- status; the scores count it apart, never as passing.
--
-- Written only by SecurityExceptionsService. Never edited and never deleted
-- by Rem0te: it is granted, and then ended once (revoked, expired or
-- evidence_changed), and the trigger below refuses anything else. The
-- target ids carry no foreign key on purpose, so a forgotten computer or a
-- deleted group leaves the record behind; a customer's deletion takes its
-- exceptions with it, as it takes everything else of the customer's.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_EXCEPTION_GRANTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_EXCEPTION_ENDED';

-- The daily score row counts the controls an exception held that day.
ALTER TABLE "EndpointScoreDaily" ADD COLUMN "postureExcepted" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "EndpointScoreDaily" ADD CONSTRAINT "EndpointScoreDaily_excepted_check" CHECK ("postureExcepted" BETWEEN 0 AND 1000);

CREATE TABLE "SecurityException" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "controlId" TEXT NOT NULL,
    "scopeKind" TEXT NOT NULL,
    "endpointId" TEXT,
    "groupId" TEXT,
    "fingerprint" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "endedAt" TIMESTAMP(3),
    "endedById" TEXT,
    "endReason" TEXT,
    CONSTRAINT "SecurityException_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityException_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- exceptions.ts SCOPE_KINDS, in order, and exactly one target for the kind.
    CONSTRAINT "SecurityException_scope_check" CHECK (
        ("scopeKind" = 'endpoint' AND "endpointId" IS NOT NULL AND "groupId" IS NULL)
        OR ("scopeKind" = 'group' AND "groupId" IS NOT NULL AND "endpointId" IS NULL)
        OR ("scopeKind" = 'customer' AND "endpointId" IS NULL AND "groupId" IS NULL)
    ),
    CONSTRAINT "SecurityException_scope_kind_check" CHECK ("scopeKind" IN ('endpoint', 'group', 'customer')),
    CONSTRAINT "SecurityException_control_check" CHECK ("controlId" ~ '^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$' AND char_length("controlId") <= 80),
    CONSTRAINT "SecurityException_fingerprint_check" CHECK ("fingerprint" ~ '^[0-9a-f]{64}$'),
    -- exceptions.ts REASON_MIN / REASON_MAX.
    CONSTRAINT "SecurityException_reason_check" CHECK (char_length(btrim("reason")) BETWEEN 3 AND 500),
    -- A required expiry, after creation and at most 365 days from it (exceptions.ts MAX_EXPIRY_DAYS).
    CONSTRAINT "SecurityException_expiry_check" CHECK ("expiresAt" > "createdAt" AND "expiresAt" <= "createdAt" + INTERVAL '365 days'),
    -- Ending is all-or-nothing, with a reason from exceptions.ts END_REASONS, in order.
    -- Only a revocation names who ended it; an expiry or changed evidence is the server's.
    CONSTRAINT "SecurityException_ended_check" CHECK (
        ("endedAt" IS NULL AND "endedById" IS NULL AND "endReason" IS NULL)
        OR ("endedAt" IS NOT NULL AND "endReason" IN ('revoked', 'expired', 'evidence_changed')
            AND (("endReason" = 'revoked') = ("endedById" IS NOT NULL)))
    )
);
CREATE INDEX "SecurityException_customerId_controlId_idx" ON "SecurityException"("customerId", "controlId");
CREATE INDEX "SecurityException_endedAt_expiresAt_idx" ON "SecurityException"("endedAt", "expiresAt");
-- One open exception per control and target.
CREATE UNIQUE INDEX "SecurityException_open_key" ON "SecurityException"("customerId", "controlId", "scopeKind", COALESCE("endpointId", ''), COALESCE("groupId", '')) WHERE "endedAt" IS NULL;

-- The target belongs to the exception's own business and tenant: a computer
-- or a group of another business, or a customer of another tenant, is refused.
CREATE FUNCTION security_exception_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = NEW."customerId" AND c."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'SecurityException: customer % is not in tenant %', NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scopeKind" = 'endpoint' AND NOT EXISTS (
    SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId" AND e."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'SecurityException: computer % is not a computer of business %', NEW."endpointId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."scopeKind" = 'group' AND NOT EXISTS (
    SELECT 1 FROM "EndpointGroup" g WHERE g.id = NEW."groupId" AND g."customerId" = NEW."customerId" AND g."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION 'SecurityException: group % is not a group of business %', NEW."groupId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_exception_same_business BEFORE INSERT ON "SecurityException"
  FOR EACH ROW EXECUTE FUNCTION security_exception_same_business();

-- The only change is ending an open exception, once: endedAt, endedById and
-- endReason from null. Nothing else about it ever changes, and an ended one
-- never changes again.
CREATE FUNCTION security_exception_end_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."endedAt" IS NOT NULL THEN
    RAISE EXCEPTION 'SecurityException: an ended exception does not change' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."endedAt" IS NULL
     OR NEW."id" IS DISTINCT FROM OLD."id" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."controlId" IS DISTINCT FROM OLD."controlId" OR NEW."scopeKind" IS DISTINCT FROM OLD."scopeKind"
     OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId" OR NEW."groupId" IS DISTINCT FROM OLD."groupId"
     OR NEW."fingerprint" IS DISTINCT FROM OLD."fingerprint" OR NEW."reason" IS DISTINCT FROM OLD."reason"
     OR NEW."expiresAt" IS DISTINCT FROM OLD."expiresAt" OR NEW."createdById" IS DISTINCT FROM OLD."createdById"
     OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt" THEN
    RAISE EXCEPTION 'SecurityException: an exception is only ended, never edited' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_exception_end_only BEFORE UPDATE ON "SecurityException"
  FOR EACH ROW EXECUTE FUNCTION security_exception_end_only();
