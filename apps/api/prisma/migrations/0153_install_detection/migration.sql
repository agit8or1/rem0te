-- 0.172 (§162, roadmap ai.install-detection): install detection, opt-in and
-- OFF by default (the owner's directive).
--
-- Observations are not stored: they are computed on read, by the closed and
-- versioned signature list in apps/api/src/install-detect/signatures.ts, from
-- what Rem0te already holds (the stored process snapshot, the software
-- inventory and its change history). Nothing new is collected from a device,
-- nothing is sent to an AI provider, and nothing is ever run, removed or
-- changed on a device because of one.
--
-- What is stored is whether it is on. The one row is made here, off. Only
-- InstallDetectService.setEnabled changes it (a Platform Admin; switching it
-- on asks for a fresh confirmation, ai.installdetect), with its audit row in
-- the same transaction, and nothing deletes it.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INSTALL_DETECT_CHANGED';

CREATE TABLE "InstallDetectSetting" (
    "id" TEXT NOT NULL DEFAULT 'global',
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "updatedById" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "InstallDetectSetting_pkey" PRIMARY KEY ("id"),
    -- One row, for the whole server.
    CONSTRAINT "InstallDetectSetting_one_row" CHECK ("id" = 'global')
);
INSERT INTO "InstallDetectSetting" ("id", "enabled") VALUES ('global', false);

CREATE FUNCTION install_detect_setting_keep() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'InstallDetectSetting: the row is never deleted; switch it off instead';
END;
$$;
CREATE TRIGGER install_detect_setting_keep BEFORE DELETE ON "InstallDetectSetting"
  FOR EACH ROW EXECUTE FUNCTION install_detect_setting_keep();
