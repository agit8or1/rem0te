-- 0.202 (§194, sec.standard-agent-portal-trust): Legacy allowed is retired,
-- the owner's decision of 2026-12-14.
--
-- A standard (legacy) Windows agent cannot verify anything, so whatever the
-- portal hands it to run is portal code as SYSTEM. From this release the
-- portal hands a standard agent nothing that runs code or changes the
-- machine; it keeps reporting (heartbeat, inventory, monitoring) until it is
-- migrated to the signed agent.
--
-- Nothing is rewritten here. A stored 'legacy_allowed' is retired by the API
-- itself (UpdateTrustService.mode(), and once at start-up), by one
-- conditional write from 'legacy_allowed' to 'signed_only' that stamps this
-- column, audited once in the sealed ActivityLog chain. SQL here could not
-- write that audit entry.
ALTER TABLE "PlatformSettings" ADD COLUMN "legacyRetiredAt" TIMESTAMP(3);

-- Retired means signed_only: the two can never disagree.
ALTER TABLE "PlatformSettings" ADD CONSTRAINT "PlatformSettings_legacyRetired_signed_only"
  CHECK ("legacyRetiredAt" IS NULL OR "updateTrustMode" = 'signed_only');
