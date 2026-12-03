-- 0.117 Furlough: patch blackout windows (pm.lifecycle, §111).
--
-- Date ranges in which the portal asks for, and hands over, no update
-- install, software deployment ring or plan under an approved schedule. A
-- customer's own, or every customer's (customerId NULL, Platform Admin only).
-- Never deleted: ending one early records who and when.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'PATCH_BLACKOUT_SET';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'PATCH_BLACKOUT_ENDED';

ALTER TABLE "ActionJob" ADD COLUMN "blackoutHeld" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "PatchBlackout" (
  "id" TEXT NOT NULL,
  "tenantId" TEXT,
  "customerId" TEXT,
  "name" TEXT NOT NULL,
  "startsAt" TIMESTAMP(3) NOT NULL,
  "endsAt" TIMESTAMP(3) NOT NULL,
  "createdById" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "endedAt" TIMESTAMP(3),
  "endedById" TEXT,
  CONSTRAINT "PatchBlackout_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "PatchBlackout_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "PatchBlackout_name_check" CHECK (char_length("name") BETWEEN 1 AND 120),
  CONSTRAINT "PatchBlackout_span_check" CHECK ("endsAt" > "startsAt" AND "endsAt" - "startsAt" <= interval '31 days'),
  CONSTRAINT "PatchBlackout_ended_check" CHECK (("endedAt" IS NULL AND "endedById" IS NULL) OR ("endedAt" IS NOT NULL AND "endedById" IS NOT NULL))
);
CREATE INDEX "PatchBlackout_customerId_endsAt_idx" ON "PatchBlackout"("customerId", "endsAt");
CREATE INDEX "PatchBlackout_endsAt_idx" ON "PatchBlackout"("endsAt");

-- Ending one early only moves it from open to ended, once, and nothing else
-- about it changes afterwards.
CREATE FUNCTION "PatchBlackout_update_guard"() RETURNS trigger AS $$
BEGIN
  IF OLD."endedAt" IS NOT NULL THEN
    RAISE EXCEPTION 'an ended blackout does not change';
  END IF;
  IF NEW."name" IS DISTINCT FROM OLD."name" OR NEW."startsAt" IS DISTINCT FROM OLD."startsAt" OR NEW."endsAt" IS DISTINCT FROM OLD."endsAt"
     OR NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" OR NEW."createdById" IS DISTINCT FROM OLD."createdById" OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt" THEN
    RAISE EXCEPTION 'a blackout is only ended early, never edited';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER "PatchBlackout_update_trg" BEFORE UPDATE ON "PatchBlackout" FOR EACH ROW EXECUTE FUNCTION "PatchBlackout_update_guard"();
