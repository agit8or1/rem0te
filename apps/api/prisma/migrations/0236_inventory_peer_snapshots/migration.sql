-- 0.289 (§296, cs.billable-inventory-peer): rem0te's side of PROPOSED P24
-- (signed inventory snapshots for ClientSt0r), behind P19's double opt-in.
-- Additive only: two nullable columns on InventorySnapshot (no row is written:
-- an added NULL column fires no row trigger, so 0232's no-update trigger is
-- untouched), one counter on IntegrationOrgMapping, one new event table.

-- The P24 peer form's digest and counts, written with each new snapshot.
ALTER TABLE "InventorySnapshot" ADD COLUMN "peerDigest" TEXT;
ALTER TABLE "InventorySnapshot" ADD COLUMN "peerCounts" JSONB;
ALTER TABLE "InventorySnapshot" ADD CONSTRAINT "InventorySnapshot_peerDigest_hex"
  CHECK ("peerDigest" IS NULL OR "peerDigest" ~ '^[a-f0-9]{64}$');

-- Each organization's own inventory event sequence.
ALTER TABLE "IntegrationOrgMapping" ADD COLUMN "lastInventorySequence" INTEGER NOT NULL DEFAULT 0;

CREATE TABLE "IntegrationInventoryEvent" (
    "id" TEXT NOT NULL,
    "peerId" TEXT NOT NULL,
    "externalOrgId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "sequence" INTEGER NOT NULL,
    "snapshotId" TEXT NOT NULL,
    "body" JSONB NOT NULL,
    "signature" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "deliveryAttempts" INTEGER NOT NULL DEFAULT 0,
    "nextDeliveryAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "ackedAt" TIMESTAMP(3),
    "lastDeliveryError" TEXT,

    CONSTRAINT "IntegrationInventoryEvent_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "IntegrationInventoryEvent_sequence_positive" CHECK ("sequence" >= 1)
);

CREATE UNIQUE INDEX "IntegrationInventoryEvent_peerId_externalOrgId_sequence_key" ON "IntegrationInventoryEvent"("peerId", "externalOrgId", "sequence");
CREATE UNIQUE INDEX "IntegrationInventoryEvent_peerId_externalOrgId_snapshotId_key" ON "IntegrationInventoryEvent"("peerId", "externalOrgId", "snapshotId");
CREATE INDEX "IntegrationInventoryEvent_ackedAt_nextDeliveryAt_idx" ON "IntegrationInventoryEvent"("ackedAt", "nextDeliveryAt");

-- What was signed never changes: only the delivery bookkeeping may move.
CREATE FUNCTION integration_inventory_event_signed() RETURNS trigger AS $$
BEGIN
  IF NEW."id" IS DISTINCT FROM OLD."id" OR NEW."peerId" IS DISTINCT FROM OLD."peerId"
     OR NEW."externalOrgId" IS DISTINCT FROM OLD."externalOrgId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."sequence" IS DISTINCT FROM OLD."sequence" OR NEW."snapshotId" IS DISTINCT FROM OLD."snapshotId"
     OR NEW."body" IS DISTINCT FROM OLD."body" OR NEW."signature" IS DISTINCT FROM OLD."signature"
     OR NEW."keyId" IS DISTINCT FROM OLD."keyId" OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt" THEN
    RAISE EXCEPTION 'INVENTORY_EVENT_SIGNED: a signed inventory event is never rewritten';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER integration_inventory_event_signed BEFORE UPDATE ON "IntegrationInventoryEvent"
  FOR EACH ROW EXECUTE FUNCTION integration_inventory_event_signed();
