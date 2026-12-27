-- 0.302 (rec.key-rotation): which key each stored segment is sealed under, so
-- the recording sweep can re-encrypt segments still under a previous key and
-- the settings card can say how many are left. Additive: one nullable column
-- and an index. No UPDATE, no DELETE: NULL means "not yet looked at" (every
-- segment written before 0.302, an R0ENC1 file), and the sweep fills it in.
--
-- Values: the 16-hex key id from the file's header (recording-store.ts
-- recordingKeyId), or 'unreadable' / 'missing' / 'invalid' when the sweep
-- could not open, find or recognise the file.
--
-- Two audit actions: SESSION_RECORDING_REKEYED (the sweep's re-encryption)
-- and CONNECT_MASTER_KEY_REWRAPPED (connect.master-key-rewrap: sealed Connect
-- keys and Quick Connect verifiers rewrapped under the current master key).
-- And LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION (sec.local-admin-offboarding-
-- rotation): a person shown a device's local administrator password lost
-- access, so its rotation is due now.

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_REKEYED';
ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_MASTER_KEY_REWRAPPED';
ALTER TYPE "ActivityAction" ADD VALUE 'LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION';

-- AlterTable
ALTER TABLE "SessionRecordingSegment" ADD COLUMN "keyId" VARCHAR(16),
  ADD CONSTRAINT "SessionRecordingSegment_keyId_check" CHECK ("keyId" IS NULL OR "keyId" ~ '^[0-9a-f]{16}$' OR "keyId" IN ('unreadable', 'missing', 'invalid'));

-- CreateIndex
CREATE INDEX "SessionRecordingSegment_stored_keyId_idx" ON "SessionRecordingSegment"("stored", "keyId");
