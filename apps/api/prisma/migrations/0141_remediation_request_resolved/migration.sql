-- 0.153: act on a remediation request (sec.remediation-request-act, §145;
-- the rules in words: docs/PUBLIC-API.md and docs/security-findings.md).
--
-- A PSA's fix request (0138) could only be dismissed by a person. From 0.153
-- Rem0te also closes it itself, `resolved`, when the finding next reads a
-- fresh pass taken after the request was made. Nothing here plans, signs or
-- runs anything: the console links a person to the existing flows, which ask
-- for every approval and confirmation they always ask for. Written only by
-- SecurityRemediationRequestsService.resolvePassed, one conditional write and
-- its audit row in one transaction.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_REMEDIATION_RESOLVED';

ALTER TABLE "SecurityRemediationRequest"
  ADD COLUMN "resolvedAt" TIMESTAMP(3),
  ADD COLUMN "resolvedEvidenceAt" TIMESTAMP(3);

-- remediation-request.ts REQUEST_STATES, in order (re-makes 0138's).
ALTER TABLE "SecurityRemediationRequest" DROP CONSTRAINT "SecurityRemediationRequest_state_check";
ALTER TABLE "SecurityRemediationRequest" ADD CONSTRAINT "SecurityRemediationRequest_state_check"
  CHECK ("state" IN ('open', 'dismissed', 'resolved'));

-- Each state carries exactly its own fields: dismissing names a person,
-- resolving names the pass that closed it, read after the request was made.
ALTER TABLE "SecurityRemediationRequest" DROP CONSTRAINT "SecurityRemediationRequest_dismissed_check";
ALTER TABLE "SecurityRemediationRequest" ADD CONSTRAINT "SecurityRemediationRequest_dismissed_check" CHECK (
    ("state" = 'open' AND "dismissedAt" IS NULL AND "dismissedById" IS NULL AND "resolvedAt" IS NULL AND "resolvedEvidenceAt" IS NULL)
    OR ("state" = 'dismissed' AND "dismissedAt" IS NOT NULL AND "dismissedById" IS NOT NULL AND "resolvedAt" IS NULL AND "resolvedEvidenceAt" IS NULL)
    OR ("state" = 'resolved' AND "dismissedAt" IS NULL AND "dismissedById" IS NULL AND "resolvedAt" IS NOT NULL
        AND "resolvedEvidenceAt" IS NOT NULL AND "resolvedEvidenceAt" > "requestedAt")
);

-- The only changes are closing an open request, once: dismissed by a person
-- or resolved by a fresh pass. Nothing else about it ever changes, and a
-- closed one never changes again. (Replaces 0138's function; its trigger is
-- unchanged and calls it by name.)
CREATE OR REPLACE FUNCTION security_remediation_request_dismiss_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."state" <> 'open' OR NEW."state" NOT IN ('dismissed', 'resolved')
     OR NEW."id" IS DISTINCT FROM OLD."id" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId" OR NEW."findingId" IS DISTINCT FROM OLD."findingId"
     OR NEW."controlId" IS DISTINCT FROM OLD."controlId" OR NEW."apiKeyId" IS DISTINCT FROM OLD."apiKeyId"
     OR NEW."externalRef" IS DISTINCT FROM OLD."externalRef" OR NEW."note" IS DISTINCT FROM OLD."note"
     OR NEW."requestedAt" IS DISTINCT FROM OLD."requestedAt" THEN
    RAISE EXCEPTION 'SecurityRemediationRequest: a request is only closed (dismissed or resolved), once, never edited' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
