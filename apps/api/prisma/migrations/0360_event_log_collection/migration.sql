-- 0.316 (§327, mon.event-log-collection; the owner's decision of 2026-12-28):
-- event log collection. A per-customer opt-in, off by default (no policy row
-- is off). The policy names the Windows logs and levels the agent forwards
-- (the Security log only when named) and the agent's cap per batch. Collected
-- events are kept 30 days and under a size cap per customer, the oldest
-- dropped first and counted on the policy row. The retention sweep deletes
-- only "CollectedEvent" rows. Additive: three tables and three audit actions.
-- No backfill, no UPDATE, no DELETE.
CREATE TABLE "EventCollectionPolicy" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "logs" TEXT[],
    "levels" INTEGER[],
    "maxBatchKb" INTEGER NOT NULL DEFAULT 128,
    "storedBytes" BIGINT NOT NULL DEFAULT 0,
    "droppedEvents" BIGINT NOT NULL DEFAULT 0,
    "droppedBytes" BIGINT NOT NULL DEFAULT 0,
    "expiredEvents" BIGINT NOT NULL DEFAULT 0,
    "refusedEvents" BIGINT NOT NULL DEFAULT 0,
    "lastDropAt" TIMESTAMP(3),
    "updatedById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "EventCollectionPolicy_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "EventCollectionPolicy_logs_check" CHECK ("logs" <@ ARRAY['Application', 'System', 'Security', 'Setup', 'Windows PowerShell']::TEXT[]),
    CONSTRAINT "EventCollectionPolicy_levels_check" CHECK ("levels" <@ ARRAY[0, 1, 2, 3, 4, 5]::INTEGER[]),
    CONSTRAINT "EventCollectionPolicy_maxBatchKb_check" CHECK ("maxBatchKb" BETWEEN 16 AND 512)
);
CREATE UNIQUE INDEX "EventCollectionPolicy_customerId_key" ON "EventCollectionPolicy"("customerId");
ALTER TABLE "EventCollectionPolicy" ADD CONSTRAINT "EventCollectionPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "CollectedEvent" (
    "id" BIGSERIAL NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "log" TEXT NOT NULL,
    "recordId" BIGINT NOT NULL,
    "eventId" BIGINT,
    "level" INTEGER,
    "provider" TEXT,
    "message" TEXT,
    "at" TIMESTAMP(3) NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "bytes" INTEGER NOT NULL,
    "redacted" BOOLEAN NOT NULL DEFAULT false,
    CONSTRAINT "CollectedEvent_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "CollectedEvent_log_check" CHECK ("log" IN ('Application', 'System', 'Security', 'Setup', 'Windows PowerShell')),
    CONSTRAINT "CollectedEvent_message_check" CHECK ("message" IS NULL OR length("message") <= 2000),
    CONSTRAINT "CollectedEvent_bytes_check" CHECK ("bytes" BETWEEN 1 AND 16384)
);
CREATE UNIQUE INDEX "CollectedEvent_endpointId_log_recordId_key" ON "CollectedEvent"("endpointId", "log", "recordId");
CREATE INDEX "CollectedEvent_customerId_at_idx" ON "CollectedEvent"("customerId", "at");
CREATE INDEX "CollectedEvent_endpointId_at_idx" ON "CollectedEvent"("endpointId", "at");
CREATE INDEX "CollectedEvent_at_idx" ON "CollectedEvent"("at");
ALTER TABLE "CollectedEvent" ADD CONSTRAINT "CollectedEvent_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "CollectedEvent" ADD CONSTRAINT "CollectedEvent_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EventCollectionCursor" (
    "endpointId" TEXT NOT NULL,
    "log" TEXT NOT NULL,
    "recordId" BIGINT NOT NULL,
    "lastBatchAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "EventCollectionCursor_pkey" PRIMARY KEY ("endpointId", "log")
);
ALTER TABLE "EventCollectionCursor" ADD CONSTRAINT "EventCollectionCursor_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TYPE "ActivityAction" ADD VALUE 'EVENT_COLLECTION_ENABLED';
ALTER TYPE "ActivityAction" ADD VALUE 'EVENT_COLLECTION_DISABLED';
ALTER TYPE "ActivityAction" ADD VALUE 'EVENT_COLLECTION_POLICY_CHANGED';
