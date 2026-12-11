-- 0.158 (§150): contract ticket-rmm-v1 revision 3, Rem0te's side
-- (cs.revision3; INTEGRATION_COORDINATION.md §5, P1–P10, agreed by ClientSt0r
-- on 2026-11-11). The rules in words: docs/integration-clientst0r.md and
-- docs/contracts/ticket-rmm-v1/README.md.
--
-- A peer's diagnostic request, fix referral, remote launch link and handoff
-- are recorded here. A record authorizes nothing: a diagnostic is an ordinary
-- DiagnosticRun requested by the mapped technician, a fix is an ordinary
-- ActionJob on the approval signer (or only a note), a launch link opens
-- Rem0te's own device page, and a handoff is a staff note.

-- Six audit actions. Their meta carries ids and closed values, never ticket,
-- note or result text.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_DIAGNOSTIC_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_FIX_RECEIVED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_HANDOFF_RECORDED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_LAUNCH_ISSUED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_LAUNCH_OPENED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_REQUEST_REFUSED';

-- CreateTable
CREATE TABLE "IntegrationRequest" (
    "id" TEXT NOT NULL,
    "peerId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "requestId" TEXT NOT NULL,
    "idempotencyKey" TEXT NOT NULL,
    "payloadSha256" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "actorUserId" TEXT NOT NULL,
    "externalOrgId" TEXT NOT NULL,
    "externalTechnicianId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "ticketId" TEXT NOT NULL,
    "ticketRef" TEXT NOT NULL,
    "ticketRevision" INTEGER,
    "state" TEXT NOT NULL,
    "lastEventSequence" INTEGER NOT NULL DEFAULT 0,
    "diagnosticKey" TEXT,
    "diagnosticRunId" TEXT,
    "maxResultBytes" INTEGER,
    "result" JSONB,
    "resultBytes" INTEGER,
    "truncated" BOOLEAN NOT NULL DEFAULT false,
    "fixKind" TEXT,
    "actionJobId" TEXT,
    "actionId" TEXT,
    "actionVersion" INTEGER,
    "statedRisk" TEXT,
    "verification" JSONB,
    "noteId" TEXT,
    "launchMode" TEXT,
    "expiresAt" TIMESTAMP(3),
    "openedAt" TIMESTAMP(3),
    "sessionId" TEXT,
    "errorCode" TEXT,
    "errorMessage" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "completedAt" TIMESTAMP(3),

    CONSTRAINT "IntegrationRequest_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IntegrationRequestEvent" (
    "id" TEXT NOT NULL,
    "requestRowId" TEXT NOT NULL,
    "peerId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "sequence" INTEGER NOT NULL,
    "type" TEXT NOT NULL,
    "body" JSONB NOT NULL,
    "signature" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "deliveryAttempts" INTEGER NOT NULL DEFAULT 0,
    "nextDeliveryAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "ackedAt" TIMESTAMP(3),
    "lastDeliveryError" TEXT,

    CONSTRAINT "IntegrationRequestEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "IntegrationRequest_kind_state_idx" ON "IntegrationRequest"("kind", "state");

-- CreateIndex
CREATE INDEX "IntegrationRequest_customerId_createdAt_idx" ON "IntegrationRequest"("customerId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationRequest_peerId_requestId_key" ON "IntegrationRequest"("peerId", "requestId");

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationRequest_peerId_kind_idempotencyKey_key" ON "IntegrationRequest"("peerId", "kind", "idempotencyKey");

-- CreateIndex
CREATE INDEX "IntegrationRequestEvent_ackedAt_nextDeliveryAt_idx" ON "IntegrationRequestEvent"("ackedAt", "nextDeliveryAt");

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationRequestEvent_requestRowId_sequence_key" ON "IntegrationRequestEvent"("requestRowId", "sequence");

-- AddForeignKey
ALTER TABLE "IntegrationRequestEvent" ADD CONSTRAINT "IntegrationRequestEvent_requestRowId_fkey" FOREIGN KEY ("requestRowId") REFERENCES "IntegrationRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- revision3.ts's closed lists, in order.
ALTER TABLE "IntegrationRequest" ADD CONSTRAINT "IntegrationRequest_kind_check"
  CHECK ("kind" IN ('diagnostic', 'fix', 'launch', 'handoff'));
ALTER TABLE "IntegrationRequest" ADD CONSTRAINT "IntegrationRequest_state_check" CHECK (
     ("kind" = 'diagnostic' AND "state" IN ('accepted', 'running', 'completed', 'failed', 'rejected'))
  OR ("kind" = 'fix' AND "state" IN ('received', 'approved', 'rejected', 'running', 'succeeded', 'failed'))
  OR ("kind" = 'launch' AND "state" = 'issued')
  OR ("kind" = 'handoff' AND "state" = 'recorded')
);
-- Each kind carries only its own fields. A referral never has an action job.
ALTER TABLE "IntegrationRequest" ADD CONSTRAINT "IntegrationRequest_fields_check" CHECK (
     ("kind" = 'diagnostic' AND "diagnosticKey" IS NOT NULL AND "maxResultBytes" BETWEEN 1024 AND 65536
        AND "actionJobId" IS NULL AND "noteId" IS NULL AND "launchMode" IS NULL)
  OR ("kind" = 'fix' AND "fixKind" IN ('proposal', 'referral') AND "statedRisk" IN ('low', 'high')
        AND "diagnosticKey" IS NULL AND "launchMode" IS NULL
        AND ("fixKind" = 'proposal' OR "actionJobId" IS NULL))
  OR ("kind" = 'launch' AND "launchMode" = 'control' AND "expiresAt" IS NOT NULL
        AND "diagnosticKey" IS NULL AND "actionJobId" IS NULL AND "noteId" IS NULL)
  OR ("kind" = 'handoff' AND "noteId" IS NOT NULL
        AND "diagnosticKey" IS NULL AND "actionJobId" IS NULL AND "launchMode" IS NULL)
);
-- A stored result is never larger than the peer asked for, and a launch link
-- lives at most fifteen minutes.
ALTER TABLE "IntegrationRequest" ADD CONSTRAINT "IntegrationRequest_result_check"
  CHECK ("resultBytes" IS NULL OR ("resultBytes" >= 0 AND "resultBytes" <= "maxResultBytes"));
ALTER TABLE "IntegrationRequest" ADD CONSTRAINT "IntegrationRequest_launch_window_check"
  CHECK ("kind" <> 'launch' OR "expiresAt" <= "createdAt" + interval '15 minutes');
ALTER TABLE "IntegrationRequestEvent" ADD CONSTRAINT "IntegrationRequestEvent_type_check" CHECK ("type" IN (
  'diagnostic.accepted', 'diagnostic.running', 'diagnostic.completed', 'diagnostic.failed', 'diagnostic.rejected',
  'fix.received', 'fix.approved', 'fix.rejected', 'fix.running', 'fix.succeeded', 'fix.failed'));
