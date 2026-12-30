-- 0.279 (§286; dm.inventory-state, dm.billing-exclusion): a computer's
-- retirement facts, a per-computer billing exclusion, and the inventory stale
-- threshold. Local only: nothing here is sent to ClientSt0r.
--
-- Additive. Four nullable or defaulted columns on "Endpoint", one defaulted
-- column on "PlatformSettings", two audit actions, closed-value CHECKs, and one
-- trigger that keeps the retirement facts with the status. The only UPDATE is
-- the backfill of computers already archived: retiredReason 'archived' and
-- retiredAt from the newest ENDPOINT_ARCHIVED audit row (read, never written:
-- ActivityLog rows are sealed). An archived computer with no such row keeps
-- retiredAt NULL: its retirement time is unknown and is shown as unknown,
-- never guessed from updatedAt. Nothing is deleted.

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'ENDPOINT_BILLING_EXCLUSION_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'INVENTORY_STATE_SETTING_CHANGED';

-- AlterTable
ALTER TABLE "Endpoint" ADD COLUMN "retiredAt" TIMESTAMP(3),
ADD COLUMN "retiredReason" TEXT,
ADD COLUMN "billingExclusion" TEXT NOT NULL DEFAULT 'none',
ADD COLUMN "billingExclusionNote" TEXT,
ADD COLUMN "billingExclusionAt" TIMESTAMP(3);

ALTER TABLE "PlatformSettings" ADD COLUMN "inventoryStaleDays" INTEGER NOT NULL DEFAULT 14;

-- Closed values, enforced here as well as in code.
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_retiredReason_check"
  CHECK ("retiredReason" IS NULL OR "retiredReason" IN ('archived', 'decommissioned', 'replaced', 'agent_removed'));
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_billingExclusion_check"
  CHECK ("billingExclusion" IN ('none', 'lab', 'spare', 'customer_owned_unmanaged', 'other'));
-- A note only beside an exclusion, and at most 200 characters.
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_billingExclusionNote_check"
  CHECK ("billingExclusionNote" IS NULL OR ("billingExclusion" <> 'none' AND char_length("billingExclusionNote") <= 200));
-- At least a day: always longer than the heartbeat-stale window (30 minutes),
-- so "stale" can never be reached before "offline" or "agent silent" is.
ALTER TABLE "PlatformSettings" ADD CONSTRAINT "PlatformSettings_inventoryStaleDays_check"
  CHECK ("inventoryStaleDays" BETWEEN 1 AND 3650);

-- Backfill: computers already archived, from the audit log's own time.
WITH archived AS (
  SELECT DISTINCT ON (a."resourceId") a."resourceId" AS id, a."createdAt" AS at
    FROM "ActivityLog" a
   WHERE a.action = 'ENDPOINT_ARCHIVED' AND a.resource = 'endpoint' AND a."resourceId" IS NOT NULL
   ORDER BY a."resourceId", a."createdAt" DESC
)
UPDATE "Endpoint" e
   SET "retiredReason" = 'archived',
       "retiredAt" = (SELECT archived.at FROM archived WHERE archived.id = e.id)
 WHERE e."status" = 'ARCHIVED';

-- The retirement facts follow the status for every writer (the API, the
-- enrolment paths, scripts): leaving ARCHIVED clears them; entering it records
-- the time and, when the writer named none, the reason 'archived'. A row that
-- stays archived keeps what it has (the backfilled unknown time included).
CREATE FUNCTION endpoint_retirement_facts() RETURNS trigger AS $$
BEGIN
  IF NEW."status" IS DISTINCT FROM 'ARCHIVED' THEN
    NEW."retiredAt" := NULL;
    NEW."retiredReason" := NULL;
  ELSIF TG_OP = 'INSERT' OR OLD."status" IS DISTINCT FROM 'ARCHIVED' THEN
    NEW."retiredAt" := coalesce(NEW."retiredAt", now());
    NEW."retiredReason" := coalesce(NEW."retiredReason", 'archived');
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER endpoint_retirement_facts
  BEFORE INSERT OR UPDATE OF "status", "retiredAt", "retiredReason" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION endpoint_retirement_facts();
