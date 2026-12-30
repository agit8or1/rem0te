-- 0.294 (§301, cs.revision5-events, cs.alert-evidence-peer): the alert kinds
-- only proposed revision 5 carries (P13, P26) get a sequence of their own, so a
-- peer that does not declare revision 5 never sees them and never sees a gap.
-- Additive: one column on each table, both with defaults that describe every
-- existing row (revision 3; no revision 5 event yet). No UPDATE, no DELETE.
--
-- The per-organization uniqueness of a sequence now includes the revision:
-- revision 3 and revision 5 events are numbered independently. Every existing
-- row is revision 3, so the new index holds wherever the old one held.

-- AlterTable
ALTER TABLE "IntegrationOrgMapping" ADD COLUMN "lastAlertR5Sequence" INTEGER NOT NULL DEFAULT 0;

-- AlterTable
ALTER TABLE "IntegrationAlertEvent" ADD COLUMN "revision" INTEGER NOT NULL DEFAULT 3,
  ADD CONSTRAINT "IntegrationAlertEvent_revision_check" CHECK ("revision" IN (3, 5));

-- DropIndex
DROP INDEX "IntegrationAlertEvent_peerId_externalOrgId_sequence_key";

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationAlertEvent_peerId_externalOrgId_revision_sequence_key" ON "IntegrationAlertEvent"("peerId", "externalOrgId", "revision", "sequence");
