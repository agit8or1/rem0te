-- 0.281 (§288, cs.alert-events-durable-emit): an alert event owed to
-- ClientSt0r is recorded before it is signed and stored, so a failed write
-- is retried by the monitoring sweep instead of lost. Additive: one table and
-- one nullable column. No backfill, no UPDATE, no DELETE of existing rows.
--
-- AlertEventIntent holds no body and is never sent: it names an alert and an
-- event type. It is deleted once every mapped organization has its event.
-- IntegrationAlertEvent.intentId ties an event to the intent it was written
-- for; the unique index allows one event per intent per organization, so a
-- retry (or two sweepers at once) can never write a second. Events written
-- before 0.281 have no intent (NULL, which the unique index does not compare).

-- CreateTable
CREATE TABLE "AlertEventIntent" (
    "id" BIGSERIAL NOT NULL,
    "alertId" TEXT NOT NULL,
    "type" VARCHAR(32) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastError" VARCHAR(200),

    CONSTRAINT "AlertEventIntent_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "AlertEventIntent_type_check" CHECK ("type" IN ('alert.raised', 'alert.updated', 'alert.resolved')),
    CONSTRAINT "AlertEventIntent_attempts_check" CHECK ("attempts" >= 0)
);

-- CreateIndex
CREATE INDEX "AlertEventIntent_nextAttemptAt_id_idx" ON "AlertEventIntent"("nextAttemptAt", "id");

-- CreateIndex
CREATE INDEX "AlertEventIntent_alertId_id_idx" ON "AlertEventIntent"("alertId", "id");

-- AddForeignKey
ALTER TABLE "AlertEventIntent" ADD CONSTRAINT "AlertEventIntent_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "MonitorAlert"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AlterTable
ALTER TABLE "IntegrationAlertEvent" ADD COLUMN "intentId" BIGINT;

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationAlertEvent_intentId_peerId_externalOrgId_key" ON "IntegrationAlertEvent"("intentId", "peerId", "externalOrgId");
