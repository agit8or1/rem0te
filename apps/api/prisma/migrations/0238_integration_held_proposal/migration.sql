-- 0.293 (§300, the owner's decision of 2026-12-24): a ClientSt0r proposal for a
-- computer under an active maintenance window (MonitorSuppression) or patch
-- blackout is HELD, not planned: no plan, no approval, no dispatch. The hold
-- never rejects the proposal and never relaxes approval; when the window ends a
-- step of the monitoring sweep re-asks it as the delegated technician through
-- the ordinary proposal path (or the peer re-asks with the same idempotency
-- key). It never reads or writes ContainmentPause (§17).
CREATE TABLE "IntegrationHeldProposal" (
  "id"             TEXT         NOT NULL,
  "peerId"         TEXT         NOT NULL,
  "idempotencyKey" TEXT         NOT NULL,
  "tenantId"       TEXT,
  "customerId"     TEXT         NOT NULL,
  "endpointId"     TEXT         NOT NULL,
  "externalOrgId"  TEXT         NOT NULL,
  "externalTechId" TEXT         NOT NULL,
  "body"           JSONB        NOT NULL,
  "bodySha256"     TEXT         NOT NULL,
  "holdKind"       TEXT         NOT NULL,
  "holdId"         TEXT         NOT NULL,
  "holdUntil"      TIMESTAMP(3) NOT NULL,
  "reason"         TEXT         NOT NULL,
  "state"          TEXT         NOT NULL DEFAULT 'held',
  "jobId"          TEXT,
  "outcomeCode"    TEXT,
  "outcomeStatus"  INTEGER,
  "outcomeMessage" TEXT,
  "lastError"      TEXT,
  "createdAt"      TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "decidedAt"      TIMESTAMP(3),
  CONSTRAINT "IntegrationHeldProposal_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "IntegrationHeldProposal_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "integration_held_kind" CHECK ("holdKind" IN ('maintenance_window', 'blackout')),
  CONSTRAINT "integration_held_state" CHECK ("state" IN ('held', 'released', 'refused')),
  CONSTRAINT "integration_held_sha" CHECK ("bodySha256" ~ '^[a-f0-9]{64}$'),
  -- Released carries its plan; refused carries the code the ordinary path answered; held carries neither.
  CONSTRAINT "integration_held_outcome" CHECK (
    ("state" = 'held' AND "jobId" IS NULL AND "outcomeCode" IS NULL AND "decidedAt" IS NULL)
    OR ("state" = 'released' AND "jobId" IS NOT NULL AND "decidedAt" IS NOT NULL)
    OR ("state" = 'refused' AND "jobId" IS NULL AND "outcomeCode" IS NOT NULL AND "decidedAt" IS NOT NULL))
);
CREATE UNIQUE INDEX "IntegrationHeldProposal_peerId_idempotencyKey_key" ON "IntegrationHeldProposal"("peerId", "idempotencyKey");
CREATE INDEX "IntegrationHeldProposal_state_holdUntil_idx" ON "IntegrationHeldProposal"("state", "holdUntil");
CREATE INDEX "IntegrationHeldProposal_customerId_idx" ON "IntegrationHeldProposal"("customerId");
