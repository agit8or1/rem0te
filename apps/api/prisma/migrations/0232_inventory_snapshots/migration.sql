-- 0.285 (§292; dm.inventory-snapshots, dm.inventory-reconciliation-api):
-- immutable inventory snapshots, one per customer per UTC day and any taken on
-- demand, with their members and the changes since the customer's previous
-- snapshot. Local, and read through the public API (Path A); nothing here is
-- signed for or sent to ClientSt0r (that is P24, not agreed).
--
-- Additive: two new tables, one audit action, closed values as CHECKs, one
-- partial unique index and these triggers:
--   - inventory_snapshot_no_update / inventory_snapshot_member_no_update
--     refuse every UPDATE: a snapshot is evidence and never changes;
--   - inventory_snapshot_delete_guard refuses a DELETE except (a) the
--     customer's own deletion (ON DELETE CASCADE: the customer row is gone)
--     and (b) the retention prune, inside a transaction that set
--     `rem0te.security_prune` to 'on' locally (0128's flag; only the retention
--     sweep sets it), of a snapshot older than 400 days when a newer snapshot
--     of the same customer exists, so a customer's newest is never pruned;
--   - inventory_snapshot_member_delete_guard refuses a member's DELETE unless
--     its snapshot is already gone (the cascade of (a) or (b));
--   - inventory_snapshot_*_no_truncate refuse TRUNCATE;
--   - inventory_snapshot_member_same_customer refuses a member whose computer
--     is not in the snapshot's customer when it is written.
-- The 400 days are retention-policy.ts's SECURITY_HISTORY_RETENTION_DAYS (the
-- owner's decision of 2026-12-08; §292 holds them equal). Columns are
-- timestamp(3) in UTC, so "now" is taken in UTC. No existing row is written.

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'INVENTORY_SNAPSHOT_TAKEN';

-- CreateTable
CREATE TABLE "InventorySnapshot" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "takenAt" TIMESTAMP(3) NOT NULL,
    "day" DATE,
    "trigger" TEXT NOT NULL,
    "ruleVersion" INTEGER NOT NULL,
    "staleAfterDays" INTEGER NOT NULL,
    "memberCount" INTEGER NOT NULL,
    "counts" JSONB NOT NULL,
    "totals" JSONB NOT NULL,
    "digest" TEXT NOT NULL,
    "previousId" TEXT,
    "changes" JSONB NOT NULL,
    "takenById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "InventorySnapshot_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "InventorySnapshotMember" (
    "snapshotId" TEXT NOT NULL,
    "ord" INTEGER NOT NULL,
    "endpointId" TEXT NOT NULL,
    "siteId" TEXT,
    "platform" TEXT NOT NULL,
    "osCaption" TEXT,
    "osBuild" TEXT,
    "deviceClass" TEXT NOT NULL,
    "agentType" TEXT NOT NULL,
    "agentVersion" TEXT,
    "enrolment" TEXT NOT NULL,
    "connectivity" TEXT NOT NULL,
    "inventoryState" TEXT NOT NULL,
    "lastCheckInAt" TIMESTAMP(3),
    "retiredAt" TIMESTAMP(3),
    "retiredReason" TEXT,
    "replacedById" TEXT,
    "replaces" TEXT[],
    "exclusion" TEXT NOT NULL,
    "serialPresent" BOOLEAN NOT NULL,

    CONSTRAINT "InventorySnapshotMember_pkey" PRIMARY KEY ("snapshotId","ord")
);

-- CreateIndex
CREATE INDEX "InventorySnapshot_customerId_takenAt_idx" ON "InventorySnapshot"("customerId", "takenAt");
CREATE INDEX "InventorySnapshot_takenAt_idx" ON "InventorySnapshot"("takenAt");
CREATE UNIQUE INDEX "InventorySnapshotMember_snapshotId_endpointId_key" ON "InventorySnapshotMember"("snapshotId", "endpointId");
-- One daily snapshot per customer per UTC day; on-demand ones are not limited here.
CREATE UNIQUE INDEX "InventorySnapshot_customerId_day_daily_key" ON "InventorySnapshot"("customerId", "day") WHERE "trigger" = 'daily';

-- AddForeignKey
ALTER TABLE "InventorySnapshot" ADD CONSTRAINT "InventorySnapshot_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "InventorySnapshotMember" ADD CONSTRAINT "InventorySnapshotMember_snapshotId_fkey" FOREIGN KEY ("snapshotId") REFERENCES "InventorySnapshot"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Closed values, enforced here as well as in code (inventory/inventory-snapshot.ts).
ALTER TABLE "InventorySnapshot" ADD CONSTRAINT "InventorySnapshot_trigger_check"
  CHECK ("trigger" IN ('daily', 'on_demand'));
ALTER TABLE "InventorySnapshot" ADD CONSTRAINT "InventorySnapshot_day_check"
  CHECK (("trigger" = 'daily') = ("day" IS NOT NULL));
ALTER TABLE "InventorySnapshot" ADD CONSTRAINT "InventorySnapshot_digest_check"
  CHECK ("digest" ~ '^[0-9a-f]{64}$');
ALTER TABLE "InventorySnapshot" ADD CONSTRAINT "InventorySnapshot_numbers_check"
  CHECK ("memberCount" >= 0 AND "ruleVersion" >= 1 AND "staleAfterDays" BETWEEN 1 AND 3650);
ALTER TABLE "InventorySnapshotMember" ADD CONSTRAINT "InventorySnapshotMember_values_check"
  CHECK ("ord" >= 0
    AND "platform" IN ('windows', 'linux', 'macos', 'other', 'unknown')
    AND "deviceClass" IN ('unknown', 'workstation', 'server', 'domain_controller', 'hypervisor', 'backup_server', 'rmm_host')
    AND "agentType" IN ('signed', 'standard', 'none')
    AND "enrolment" IN ('pending', 'claimed', 'active', 'revoked', 'none')
    AND "connectivity" IN ('online', 'agent_silent', 'offline')
    AND "inventoryState" IN ('active', 'offline', 'stale', 'retired', 'pending')
    AND ("retiredReason" IS NULL OR "retiredReason" IN ('archived', 'decommissioned', 'replaced', 'agent_removed'))
    AND ("inventoryState" = 'retired') = ("retiredReason" IS NOT NULL)
    AND "exclusion" IN ('none', 'lab', 'spare', 'customer_owned_unmanaged', 'other'));

-- A snapshot and its members never change.
CREATE FUNCTION inventory_snapshot_no_update() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION '%: an inventory snapshot never changes', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER inventory_snapshot_no_update BEFORE UPDATE ON "InventorySnapshot"
  FOR EACH ROW EXECUTE FUNCTION inventory_snapshot_no_update();
CREATE TRIGGER inventory_snapshot_member_no_update BEFORE UPDATE ON "InventorySnapshotMember"
  FOR EACH ROW EXECUTE FUNCTION inventory_snapshot_no_update();
CREATE TRIGGER inventory_snapshot_no_truncate BEFORE TRUNCATE ON "InventorySnapshot"
  FOR EACH STATEMENT EXECUTE FUNCTION inventory_snapshot_no_update();
CREATE TRIGGER inventory_snapshot_member_no_truncate BEFORE TRUNCATE ON "InventorySnapshotMember"
  FOR EACH STATEMENT EXECUTE FUNCTION inventory_snapshot_no_update();

-- Deleted only with its customer, or by the retention prune past 400 days (the customer's newest kept).
CREATE FUNCTION inventory_snapshot_delete_guard() RETURNS trigger AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c."id" = OLD."customerId") THEN
    RETURN OLD;
  END IF;
  IF current_setting('rem0te.security_prune', true) = 'on'
     AND OLD."takenAt" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND EXISTS (SELECT 1 FROM "InventorySnapshot" x WHERE x."customerId" = OLD."customerId" AND x."takenAt" > OLD."takenAt") THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'InventorySnapshot: deleted only with its customer, or by the retention prune when older than 400 days and not the customer''s newest'
    USING ERRCODE = 'integrity_constraint_violation';
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER inventory_snapshot_delete_guard BEFORE DELETE ON "InventorySnapshot"
  FOR EACH ROW EXECUTE FUNCTION inventory_snapshot_delete_guard();

-- A member goes only with its snapshot.
CREATE FUNCTION inventory_snapshot_member_delete_guard() RETURNS trigger AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "InventorySnapshot" s WHERE s."id" = OLD."snapshotId") THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'InventorySnapshotMember: a member is deleted only with its snapshot'
    USING ERRCODE = 'integrity_constraint_violation';
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER inventory_snapshot_member_delete_guard BEFORE DELETE ON "InventorySnapshotMember"
  FOR EACH ROW EXECUTE FUNCTION inventory_snapshot_member_delete_guard();

-- A member is a computer of the snapshot's customer when it is written.
CREATE FUNCTION inventory_snapshot_member_same_customer() RETURNS trigger AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM "InventorySnapshot" s JOIN "Endpoint" e ON e."customerId" = s."customerId"
     WHERE s."id" = NEW."snapshotId" AND e."id" = NEW."endpointId") THEN
    RAISE EXCEPTION 'an inventory snapshot member is a computer of the snapshot''s customer'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER inventory_snapshot_member_same_customer BEFORE INSERT ON "InventorySnapshotMember"
  FOR EACH ROW EXECUTE FUNCTION inventory_snapshot_member_same_customer();
