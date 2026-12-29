-- 0.256 (§258, linux.headless-enrolment, linux.management-worker): a Linux
-- computer can enrol and be managed with no RustDesk installed.
--
-- RustdeskNode holds the device credential (agentSecretHash and the rotation
-- state) and was keyed by a NOT NULL RustDesk ID. A headless computer has no
-- RustDesk, so it gets a management identity of its own instead of a made-up
-- RustDesk ID: managementId, `rm-` and 32 lower-case hex characters, made by
-- its installer from /dev/urandom. Exactly the same secret proofs apply to it.
-- Existing rows are untouched: every one has a RustDesk ID and no
-- managementId, which the CHECK below accepts.
ALTER TABLE "RustdeskNode" ALTER COLUMN "rustdeskId" DROP NOT NULL;
ALTER TABLE "RustdeskNode" ADD COLUMN "managementId" TEXT;
CREATE UNIQUE INDEX "RustdeskNode_managementId_key" ON "RustdeskNode"("managementId");
ALTER TABLE "RustdeskNode" ADD CONSTRAINT "RustdeskNode_identity_present"
  CHECK ("rustdeskId" IS NOT NULL OR "managementId" IS NOT NULL);
ALTER TABLE "RustdeskNode" ADD CONSTRAINT "RustdeskNode_managementId_format"
  CHECK ("managementId" IS NULL OR "managementId" ~ '^rm-[0-9a-f]{32}$');

-- What the signed Linux management worker last reported on its own poll
-- (never the read-only sh agent's heartbeat). Self-reported: it decides only
-- whether the portal offers a Linux plan, which the worker verifies itself.
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerVersion" TEXT;
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerSha256" TEXT;
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerArch" TEXT;
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerActions" TEXT[] DEFAULT ARRAY[]::TEXT[];
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerSeenAt" TIMESTAMP(3);
