-- 0.310 (macos.management-worker, the owner's decision of 2026-12-28): what
-- the signed macOS management worker last reported on its own poll (POST
-- /enrollment/worker/poll, the device secret): its version, its own SHA-256,
-- its architecture, when it last polled and its last signed self-update.
-- Self-reported, for the console and the update decision; never written by
-- the read-only macOS sh agent's heartbeat. Kept apart from the Linux
-- worker's columns, which Linux-only readers (plans, Proxmox) read.
ALTER TABLE "Endpoint" ADD COLUMN "macosWorkerVersion" TEXT;
ALTER TABLE "Endpoint" ADD COLUMN "macosWorkerSha256" TEXT;
ALTER TABLE "Endpoint" ADD COLUMN "macosWorkerArch" TEXT;
ALTER TABLE "Endpoint" ADD COLUMN "macosWorkerSeenAt" TIMESTAMP(3);
ALTER TABLE "Endpoint" ADD COLUMN "macosWorkerUpdate" TEXT;
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_macos_worker_sha256_check"
  CHECK ("macosWorkerSha256" IS NULL OR "macosWorkerSha256" ~ '^[0-9a-f]{64}$');
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_macos_worker_arch_check"
  CHECK ("macosWorkerArch" IS NULL OR "macosWorkerArch" IN ('amd64', 'arm64'));
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_macos_worker_update_check"
  CHECK ("macosWorkerUpdate" IS NULL OR "macosWorkerUpdate" ~ '^(installed|committed|rolled_back|refused|failed) [0-9a-f]{12} [0-9a-f]{12}$');
