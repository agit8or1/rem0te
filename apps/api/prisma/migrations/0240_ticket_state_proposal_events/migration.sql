-- 0.295 (§302): PROPOSED P27 (ticket state on an alert, as a view) and P28
-- (action-proposal status as signed events), both built and switched off.
-- Additive: two nullable columns and two tables. No UPDATE, no DELETE.
--
-- MonitorAlert.ticketState is the peer's ticket state as it last said it; it is
-- a view and nothing reads it to change the alert. IntegrationProposalStream is
-- one proposal's event stream position; IntegrationProposalEvent its signed,
-- sequenced events. Both cascade with their plan.

-- AlterTable
ALTER TABLE "MonitorAlert" ADD COLUMN "ticketState" VARCHAR(16),
  ADD COLUMN "ticketStateAt" TIMESTAMP(3),
  ADD CONSTRAINT "MonitorAlert_ticketState_check" CHECK ("ticketState" IS NULL OR "ticketState" IN ('open', 'acknowledged', 'resolved', 'closed')),
  ADD CONSTRAINT "MonitorAlert_ticketState_pair_check" CHECK (("ticketState" IS NULL) = ("ticketStateAt" IS NULL));

-- CreateTable
CREATE TABLE "IntegrationProposalStream" (
    "jobId" TEXT NOT NULL,
    "peerId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "lastSequence" INTEGER NOT NULL DEFAULT 0,
    "lastStep" VARCHAR(32),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IntegrationProposalStream_pkey" PRIMARY KEY ("jobId"),
    CONSTRAINT "IntegrationProposalStream_lastSequence_check" CHECK ("lastSequence" >= 0),
    CONSTRAINT "IntegrationProposalStream_lastStep_check" CHECK ("lastStep" IS NULL OR "lastStep" IN ('awaiting_approval', 'approved', 'scheduled', 'dispatched', 'succeeded', 'failed', 'rejected', 'canceled', 'expired', 'not_executed', 'unknown', 'verified', 'unresolved'))
);

-- CreateTable
CREATE TABLE "IntegrationProposalEvent" (
    "id" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "peerId" TEXT NOT NULL,
    "externalOrgId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "sequence" INTEGER NOT NULL,
    "type" VARCHAR(40) NOT NULL,
    "body" JSONB NOT NULL,
    "signature" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "deliveryAttempts" INTEGER NOT NULL DEFAULT 0,
    "nextDeliveryAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "ackedAt" TIMESTAMP(3),
    "lastDeliveryError" TEXT,

    CONSTRAINT "IntegrationProposalEvent_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "IntegrationProposalEvent_sequence_check" CHECK ("sequence" >= 1),
    CONSTRAINT "IntegrationProposalEvent_type_check" CHECK ("type" LIKE 'proposal.%')
);

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationProposalEvent_jobId_sequence_key" ON "IntegrationProposalEvent"("jobId", "sequence");

-- CreateIndex
CREATE INDEX "IntegrationProposalEvent_ackedAt_nextDeliveryAt_idx" ON "IntegrationProposalEvent"("ackedAt", "nextDeliveryAt");

-- AddForeignKey
ALTER TABLE "IntegrationProposalStream" ADD CONSTRAINT "IntegrationProposalStream_jobId_fkey" FOREIGN KEY ("jobId") REFERENCES "ActionJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "IntegrationProposalEvent" ADD CONSTRAINT "IntegrationProposalEvent_jobId_fkey" FOREIGN KEY ("jobId") REFERENCES "ActionJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;
