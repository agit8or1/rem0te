-- 0.308 (dm.agent-update on Linux, §312): what the Linux management worker
-- last reported about its own signed self-update, "<phase> <from> <to>"
-- (the first 12 hex characters of each build's SHA-256). Self-reported, for
-- the console; whether an update is asked for is decided from the digest the
-- worker reports against the signed build, never from this.
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerUpdate" TEXT;
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_linux_worker_update_check"
  CHECK ("linuxWorkerUpdate" IS NULL OR "linuxWorkerUpdate" ~ '^(installed|committed|rolled_back|refused|failed) [0-9a-f]{12} [0-9a-f]{12}$');
