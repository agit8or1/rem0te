-- 0.304 (pm.linux-schedule-signer-window, the owner's decision of 2026-12-27):
-- a Linux maintenance policy's schedule signed into a document the approval
-- signer holds. The portal mirrors the signer's record here: its id, the
-- document's digest, what it covers (schedule and zones, signerCoverage),
-- the policy revision it was proposed from, and the signer's last answer.
-- Every column is nullable with no default: a policy made before 0.304 has
-- none, which is "not signed": its plans keep the portal's hold and say so.
-- Nothing is proposed for it until someone with edit rights sends it.
ALTER TABLE "LinuxMaintenancePolicy"
  ADD COLUMN "signerScheduleId" TEXT,
  ADD COLUMN "signerDigest" TEXT,
  ADD COLUMN "signerCoverage" TEXT,
  ADD COLUMN "signerRevision" INTEGER,
  ADD COLUMN "signerStatus" TEXT,
  ADD COLUMN "signerApprovalUrl" TEXT,
  ADD COLUMN "signerMessage" TEXT,
  ADD COLUMN "signerCheckedAt" TIMESTAMP(3);
ALTER TABLE "LinuxMaintenancePolicy" ADD CONSTRAINT "LinuxMaintenancePolicy_signerStatus"
  CHECK ("signerStatus" IS NULL OR "signerStatus" IN ('AWAITING_APPROVAL', 'ACTIVE', 'REJECTED', 'REVOKED', 'EXPIRED', 'REFUSED'));
ALTER TABLE "LinuxMaintenancePolicy" ADD CONSTRAINT "LinuxMaintenancePolicy_signerId"
  CHECK ("signerScheduleId" IS NULL OR ("signerScheduleId" ~ '^[a-f0-9]{32}$' AND "signerDigest" ~ '^[a-f0-9]{64}$' AND "signerCoverage" ~ '^[a-f0-9]{64}$' AND "signerRevision" >= 1));
