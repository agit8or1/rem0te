-- Guided setup (0.96, UX P1-10a): which optional setup steps a Platform Admin
-- skipped. Only the optional steps of apps/api/src/setup/setup-steps.ts
-- (OPTIONAL_STEPS, in that order) may appear; a required step never can.
ALTER TABLE "PlatformSettings" ADD COLUMN "setupSkipped" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

ALTER TABLE "PlatformSettings" ADD CONSTRAINT "PlatformSettings_setupSkipped_check"
  CHECK ("setupSkipped" <@ ARRAY['branding', 'signer', 'signed_updates', 'technicians', 'monitoring', 'notifications', 'psa', 'ai', 'backup']::TEXT[]
         AND cardinality("setupSkipped") <= 9);

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SETUP_STEP_SKIPPED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SETUP_STEP_RESUMED';
