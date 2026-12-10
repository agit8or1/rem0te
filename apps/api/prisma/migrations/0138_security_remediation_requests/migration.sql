-- 0.149: the security request API for PSA tools (sec.api-reassess,
-- sec.api-remediation-request, §141; the rules in words: docs/PUBLIC-API.md).
--
-- Re-checking a device needs no table: it queues the existing read-only
-- security catalog keys as ordinary requester-less diagnostic runs (0113's
-- CHECK already allows exactly those keys without a requester). Its audit
-- row is new.
--
-- A remediation request is a record and nothing else: a PSA asked for one
-- failing finding to be fixed. It creates no plan, asks no signer and runs
-- nothing; a person with security:configure sees it and acts through the
-- existing flows, or dismisses it. Written only by
-- SecurityRemediationRequestsService: inserted open, then dismissed once.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_REASSESS_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_REMEDIATION_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_REMEDIATION_DISMISSED';

CREATE TABLE "SecurityRemediationRequest" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "controlId" TEXT NOT NULL,
    "apiKeyId" TEXT NOT NULL,
    "externalRef" TEXT,
    "note" TEXT,
    "state" TEXT NOT NULL DEFAULT 'open',
    "requestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "dismissedAt" TIMESTAMP(3),
    "dismissedById" TEXT,
    CONSTRAINT "SecurityRemediationRequest_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityRemediationRequest_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityRemediationRequest_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityRemediationRequest_id_check" CHECK ("id" ~ '^[0-9a-f]{32}$'),
    CONSTRAINT "SecurityRemediationRequest_ids_check" CHECK ("findingId" ~ '^[A-Za-z0-9_-]{1,64}$' AND "apiKeyId" ~ '^[A-Za-z0-9_-]{1,64}$'),
    CONSTRAINT "SecurityRemediationRequest_control_check" CHECK ("controlId" ~ '^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$' AND char_length("controlId") <= 80),
    -- remediation-request.ts EXTERNAL_REF_RE and NOTE_MAX: refused, never trimmed.
    CONSTRAINT "SecurityRemediationRequest_ref_check" CHECK ("externalRef" IS NULL OR "externalRef" ~ '^[A-Za-z0-9._:#/-]{1,64}$'),
    CONSTRAINT "SecurityRemediationRequest_note_check" CHECK ("note" IS NULL OR (char_length("note") BETWEEN 1 AND 500 AND "note" !~ '[[:cntrl:]]')),
    -- remediation-request.ts REQUEST_STATES, in order; dismissing is all-or-nothing.
    CONSTRAINT "SecurityRemediationRequest_state_check" CHECK ("state" IN ('open', 'dismissed')),
    CONSTRAINT "SecurityRemediationRequest_dismissed_check" CHECK (
        ("state" = 'open' AND "dismissedAt" IS NULL AND "dismissedById" IS NULL)
        OR ("state" = 'dismissed' AND "dismissedAt" IS NOT NULL AND "dismissedById" IS NOT NULL)
    )
);
CREATE INDEX "SecurityRemediationRequest_customerId_state_idx" ON "SecurityRemediationRequest"("customerId", "state");
CREATE INDEX "SecurityRemediationRequest_endpointId_state_idx" ON "SecurityRemediationRequest"("endpointId", "state");
-- One open request per computer and control: a second ask is the first one.
CREATE UNIQUE INDEX "SecurityRemediationRequest_one_open" ON "SecurityRemediationRequest"("endpointId", "controlId") WHERE "state" = 'open';

-- A request belongs to its computer's own business and tenant (the 0113 function).
CREATE TRIGGER security_remediation_request_same_business BEFORE INSERT ON "SecurityRemediationRequest"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- The only change is dismissing an open request, once. Nothing else about it
-- ever changes, and a dismissed one never changes again.
CREATE FUNCTION security_remediation_request_dismiss_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."state" <> 'open' OR NEW."state" <> 'dismissed'
     OR NEW."id" IS DISTINCT FROM OLD."id" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId" OR NEW."findingId" IS DISTINCT FROM OLD."findingId"
     OR NEW."controlId" IS DISTINCT FROM OLD."controlId" OR NEW."apiKeyId" IS DISTINCT FROM OLD."apiKeyId"
     OR NEW."externalRef" IS DISTINCT FROM OLD."externalRef" OR NEW."note" IS DISTINCT FROM OLD."note"
     OR NEW."requestedAt" IS DISTINCT FROM OLD."requestedAt" THEN
    RAISE EXCEPTION 'SecurityRemediationRequest: a request is only dismissed, once, never edited' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_remediation_request_dismiss_only BEFORE UPDATE ON "SecurityRemediationRequest"
  FOR EACH ROW EXECUTE FUNCTION security_remediation_request_dismiss_only();

-- A computer that changes business (or tenant, or returns to the pool)
-- takes none of its requests with it: they were the old business's.
CREATE FUNCTION security_remediation_request_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "SecurityRemediationRequest" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER endpoint_security_remediation_request_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION security_remediation_request_forget_on_move();
