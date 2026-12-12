-- 0.193.0: the update-trust mode is a choice, never a default (daily audit
-- 2026-12-12, item 1).
--
-- Until 0.193 the column defaulted to 'legacy_allowed'. So a portal that had
-- set up signed releases still let every legacy Windows agent run whatever
-- PowerShell the portal served, as SYSTEM, unless someone switched it off.
-- From 0.193 NULL means "nobody chose". UpdateTrustService.mode() reads it
-- as signed_only when a signed repository is configured, and records that
-- once, audited. It reads it as legacy_allowed only while there is no signed
-- repository, which is the only way an unsigned portal can install anything.
--
-- A 'legacy_allowed' that someone chose is kept. It was audited when it was
-- set: directly (metadata.after.mode) or through an approved trust review
-- (metadata.after.updateTrustMode). Every other value except 'signed_only' is
-- the old default (or unknown) and becomes NULL. 'signed_only' is untouched.
ALTER TABLE "PlatformSettings" ALTER COLUMN "updateTrustMode" DROP DEFAULT;
ALTER TABLE "PlatformSettings" ALTER COLUMN "updateTrustMode" DROP NOT NULL;

UPDATE "PlatformSettings"
   SET "updateTrustMode" = NULL
 WHERE "updateTrustMode" IS DISTINCT FROM 'signed_only'
   AND NOT ("updateTrustMode" = 'legacy_allowed' AND EXISTS (
         SELECT 1 FROM "ActivityLog" a
          WHERE a."resource" = 'update_trust'
            AND (a."metadata"->'after'->>'mode' = 'legacy_allowed'
                 OR a."metadata"->'after'->>'updateTrustMode' = 'legacy_allowed')));

ALTER TABLE "PlatformSettings" ADD CONSTRAINT "PlatformSettings_updateTrustMode_known"
  CHECK ("updateTrustMode" IS NULL OR "updateTrustMode" IN ('legacy_allowed', 'signed_only'));
