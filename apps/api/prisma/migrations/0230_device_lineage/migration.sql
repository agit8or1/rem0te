-- 0.283 (§290; dm.reenrol-lineage, dm.duplicate-detection): re-enrolment and
-- replacement lineage, and suggested duplicate computers. Local only: nothing
-- here is sent to ClientSt0r.
--
-- Additive. One nullable self-reference on "Endpoint" (the computer that
-- replaced this one), one new table of suggestions, two audit actions, closed
-- values as CHECKs, and three triggers:
--   - endpoint_retirement_facts (0226) is replaced by a version that also
--     clears "replacedById" whenever the computer is no longer retired as
--     replaced (restored, or re-archived for another reason), so a link never
--     outlives the retirement it explains;
--   - device_duplicate_same_customer refuses a suggestion whose two computers
--     are not both in its customer when it is written;
--   - device_duplicate_final refuses changing the state of a dismissed or
--     confirmed suggestion: dismissed stays dismissed.
-- No UPDATE or DELETE of existing rows. Nothing is merged or removed.

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'DEVICE_DUPLICATE_CONFIRMED';
ALTER TYPE "ActivityAction" ADD VALUE 'DEVICE_DUPLICATE_DISMISSED';

-- AlterTable
ALTER TABLE "Endpoint" ADD COLUMN "replacedById" TEXT;

-- CreateTable
CREATE TABLE "DeviceDuplicateSuggestion" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "olderEndpointId" TEXT NOT NULL,
    "newerEndpointId" TEXT NOT NULL,
    "basis" TEXT NOT NULL DEFAULT 'serial',
    "matchKey" TEXT NOT NULL,
    "state" TEXT NOT NULL DEFAULT 'open',
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "clearedAt" TIMESTAMP(3),
    "decidedAt" TIMESTAMP(3),
    "decidedById" TEXT,

    CONSTRAINT "DeviceDuplicateSuggestion_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Endpoint_replacedById_idx" ON "Endpoint"("replacedById");
CREATE INDEX "DeviceDuplicateSuggestion_customerId_state_idx" ON "DeviceDuplicateSuggestion"("customerId", "state");
CREATE INDEX "DeviceDuplicateSuggestion_newerEndpointId_idx" ON "DeviceDuplicateSuggestion"("newerEndpointId");
CREATE INDEX "DeviceDuplicateSuggestion_state_idx" ON "DeviceDuplicateSuggestion"("state");
CREATE UNIQUE INDEX "DeviceDuplicateSuggestion_olderEndpointId_newerEndpointId_basis_key" ON "DeviceDuplicateSuggestion"("olderEndpointId", "newerEndpointId", "basis");

-- AddForeignKey
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_replacedById_fkey" FOREIGN KEY ("replacedById") REFERENCES "Endpoint"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_olderEndpointId_fkey" FOREIGN KEY ("olderEndpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_newerEndpointId_fkey" FOREIGN KEY ("newerEndpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Closed values, enforced here as well as in code.
-- A replacement link only on a computer retired as replaced, and never itself.
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_replacedById_check"
  CHECK ("replacedById" IS NULL OR ("replacedById" <> "id" AND "status" = 'ARCHIVED' AND "retiredReason" = 'replaced'));
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_basis_check"
  CHECK ("basis" IN ('serial'));
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_state_check"
  CHECK ("state" IN ('open', 'dismissed', 'confirmed', 'cleared'));
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_pair_check"
  CHECK ("olderEndpointId" <> "newerEndpointId");
-- A decision has a time; an undecided row has none.
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_decided_check"
  CHECK (("state" IN ('dismissed', 'confirmed')) = ("decidedAt" IS NOT NULL));
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_matchKey_check"
  CHECK (char_length("matchKey") BETWEEN 4 AND 40);

-- 0226's function, plus: no replacement link once the computer is not retired as replaced.
CREATE OR REPLACE FUNCTION endpoint_retirement_facts() RETURNS trigger AS $$
BEGIN
  IF NEW."status" IS DISTINCT FROM 'ARCHIVED' THEN
    NEW."retiredAt" := NULL;
    NEW."retiredReason" := NULL;
  ELSIF TG_OP = 'INSERT' OR OLD."status" IS DISTINCT FROM 'ARCHIVED' THEN
    NEW."retiredAt" := coalesce(NEW."retiredAt", now());
    NEW."retiredReason" := coalesce(NEW."retiredReason", 'archived');
  END IF;
  IF NEW."retiredReason" IS DISTINCT FROM 'replaced' THEN
    NEW."replacedById" := NULL;
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;

DROP TRIGGER endpoint_retirement_facts ON "Endpoint";
CREATE TRIGGER endpoint_retirement_facts
  BEFORE INSERT OR UPDATE OF "status", "retiredAt", "retiredReason", "replacedById" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION endpoint_retirement_facts();

-- A suggestion never crosses customers: both computers are in its customer when it is written.
CREATE FUNCTION device_duplicate_same_customer() RETURNS trigger AS $$
BEGIN
  IF (SELECT count(*) FROM "Endpoint" e
       WHERE e."id" IN (NEW."olderEndpointId", NEW."newerEndpointId") AND e."customerId" = NEW."customerId") <> 2 THEN
    RAISE EXCEPTION 'a duplicate suggestion names two computers of its own customer'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER device_duplicate_same_customer
  BEFORE INSERT OR UPDATE OF "customerId", "olderEndpointId", "newerEndpointId" ON "DeviceDuplicateSuggestion"
  FOR EACH ROW EXECUTE FUNCTION device_duplicate_same_customer();

-- A decision is final: a dismissed or confirmed suggestion keeps its state.
CREATE FUNCTION device_duplicate_final() RETURNS trigger AS $$
BEGIN
  IF OLD."state" IN ('dismissed', 'confirmed') AND NEW."state" IS DISTINCT FROM OLD."state" THEN
    RAISE EXCEPTION 'a % duplicate suggestion keeps its state', OLD."state"
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;

CREATE TRIGGER device_duplicate_final
  BEFORE UPDATE OF "state" ON "DeviceDuplicateSuggestion"
  FOR EACH ROW EXECUTE FUNCTION device_duplicate_final();
