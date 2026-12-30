-- 0.291 (§297; dm.duplicate-detection, dm.duplicate-hardware-id): the Entra
-- device id and the MDM enrolment id a computer reads about itself (0.282,
-- EndpointInventory) become bases for a duplicate suggestion beside the
-- serial, and restoring a computer that was retired as replaced reopens its
-- confirmed suggestion for a person to decide again. Local only.
--
-- Additive. Two nullable columns, one audit action, the basis CHECK widened,
-- one partial unique index, and 0230's device_duplicate_final replaced:
--   - "DeviceDuplicateSuggestion_pair_live_key": at most ONE open, dismissed or
--     confirmed suggestion per pair of computers, whatever its basis. The same
--     two computers matching on their serial and their Entra id are one
--     suggestion, and a pair a person dismissed is not suggested again on
--     another basis. Cleared rows are not counted (history).
--   - device_duplicate_final: dismissed stays dismissed, always. A confirmed
--     suggestion may go back to open ONLY when its older computer is no longer
--     retired (it was restored) and the update records who reopened it and
--     when. Nothing else leaves a decided state.
-- No UPDATE or DELETE of existing rows. Nothing is merged, moved or removed.

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'DEVICE_DUPLICATE_REOPENED';

-- AlterTable
ALTER TABLE "DeviceDuplicateSuggestion" ADD COLUMN "reopenedAt" TIMESTAMP(3);
ALTER TABLE "DeviceDuplicateSuggestion" ADD COLUMN "reopenedById" TEXT;

-- The bases: the serial (0230), and the two identifiers read on the device.
ALTER TABLE "DeviceDuplicateSuggestion" DROP CONSTRAINT "DeviceDuplicateSuggestion_basis_check";
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_basis_check"
  CHECK ("basis" IN ('serial', 'entra_device_id', 'mdm_enrollment_id'));
-- Who reopened it goes with when.
ALTER TABLE "DeviceDuplicateSuggestion" ADD CONSTRAINT "DeviceDuplicateSuggestion_reopened_check"
  CHECK ("reopenedById" IS NULL OR "reopenedAt" IS NOT NULL);

-- One live or decided suggestion per pair, whatever the basis.
CREATE UNIQUE INDEX "DeviceDuplicateSuggestion_pair_live_key" ON "DeviceDuplicateSuggestion"("olderEndpointId", "newerEndpointId")
  WHERE "state" IN ('open', 'dismissed', 'confirmed');

-- A decision is final, except that restoring a replaced computer reopens its confirmation.
CREATE OR REPLACE FUNCTION device_duplicate_final() RETURNS trigger AS $$
BEGIN
  IF OLD."state" IN ('dismissed', 'confirmed') AND NEW."state" IS DISTINCT FROM OLD."state" THEN
    IF OLD."state" = 'confirmed' AND NEW."state" = 'open'
       AND NEW."reopenedAt" IS NOT NULL AND NEW."reopenedAt" IS DISTINCT FROM OLD."reopenedAt"
       AND EXISTS (SELECT 1 FROM "Endpoint" e WHERE e."id" = OLD."olderEndpointId" AND e."status" <> 'ARCHIVED') THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'a % duplicate suggestion keeps its state', OLD."state"
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$ LANGUAGE plpgsql;
