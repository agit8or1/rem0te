-- 0.262 (§265, rec.*): session recording. The signed Windows agent's
-- recordings (timed JPEG frames in hash-chained, device-signed segments),
-- one grant per playback or download, a customer's own setting, the MSP's
-- default on PlatformSettings, and each computer's pinned recording key.
-- Additive: five tables, three columns, ten audit actions. No backfill, no
-- UPDATE, no DELETE of existing rows. Recording is off unless chosen.
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_STARTED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_ENDED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_VIEWED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_DOWNLOADED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_DELETED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_EXPIRED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_SETTING_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_KEY_PINNED';
ALTER TYPE "ActivityAction" ADD VALUE 'SESSION_RECORDING_KEY_FORGOTTEN';

ALTER TABLE "PlatformSettings" ADD COLUMN "sessionRecordingMode" TEXT NOT NULL DEFAULT 'off';
ALTER TABLE "PlatformSettings" ADD COLUMN "sessionRecordingRetentionDays" INTEGER NOT NULL DEFAULT 90;
ALTER TABLE "PlatformSettings" ADD COLUMN "sessionRecordingFps" INTEGER NOT NULL DEFAULT 1;
ALTER TABLE "PlatformSettings" ADD CONSTRAINT "PlatformSettings_session_recording_bounds" CHECK (
  "sessionRecordingMode" IN ('off', 'all', 'unattended')
  AND "sessionRecordingRetentionDays" BETWEEN 7 AND 400
  AND "sessionRecordingFps" BETWEEN 1 AND 5
);

CREATE TABLE "SessionRecording" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "supportSessionId" TEXT,
    "state" TEXT NOT NULL DEFAULT 'RECORDING',
    "incompleteReason" TEXT,
    "mode" TEXT NOT NULL,
    "attended" BOOLEAN,
    "attribution" TEXT NOT NULL,
    "deviceKey" TEXT NOT NULL,
    "keyChanged" BOOLEAN NOT NULL DEFAULT false,
    "startStatementSha256" TEXT NOT NULL,
    "startStatement" TEXT NOT NULL,
    "startedAt" TIMESTAMP(3) NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastActivityAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "endedAt" TIMESTAMP(3),
    "endReason" TEXT,
    "endVerified" BOOLEAN NOT NULL DEFAULT false,
    "endStatement" TEXT,
    "segmentCount" INTEGER NOT NULL DEFAULT 0,
    "frameCount" INTEGER NOT NULL DEFAULT 0,
    "bytes" BIGINT NOT NULL DEFAULT 0,
    "lastSha256" TEXT NOT NULL,
    "fps" INTEGER NOT NULL,
    "retentionDays" INTEGER NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "deletedAt" TIMESTAMP(3),
    "deletedById" TEXT,
    "deleteReason" TEXT,
    "agentVersion" TEXT,
    CONSTRAINT "SessionRecording_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SessionRecording_state" CHECK ("state" IN ('RECORDING', 'COMPLETE', 'INCOMPLETE', 'EXPIRED', 'DELETED')),
    -- Complete means proven: a verified end statement, a key that did not
    -- change, and no reason to doubt it. Unknown is never complete.
    CONSTRAINT "SessionRecording_complete_is_proven" CHECK ("state" <> 'COMPLETE' OR ("endVerified" AND NOT "keyChanged" AND "incompleteReason" IS NULL AND "endReason" = 'session_ended')),
    CONSTRAINT "SessionRecording_incomplete_has_reason" CHECK ("state" <> 'INCOMPLETE' OR "incompleteReason" IS NOT NULL),
    CONSTRAINT "SessionRecording_mode" CHECK ("mode" IN ('all', 'unattended')),
    CONSTRAINT "SessionRecording_attribution" CHECK ("attribution" IN ('only_recent_launch', 'none', 'ambiguous')),
    CONSTRAINT "SessionRecording_bounds" CHECK ("fps" BETWEEN 1 AND 5 AND "retentionDays" BETWEEN 7 AND 400 AND "segmentCount" >= 0 AND "bytes" >= 0)
);
CREATE UNIQUE INDEX "SessionRecording_startStatementSha256_key" ON "SessionRecording"("startStatementSha256");
CREATE INDEX "SessionRecording_customerId_startedAt_idx" ON "SessionRecording"("customerId", "startedAt");
CREATE INDEX "SessionRecording_endpointId_startedAt_idx" ON "SessionRecording"("endpointId", "startedAt");
CREATE INDEX "SessionRecording_state_lastActivityAt_idx" ON "SessionRecording"("state", "lastActivityAt");
CREATE INDEX "SessionRecording_expiresAt_idx" ON "SessionRecording"("expiresAt");

CREATE TABLE "SessionRecordingSegment" (
    "id" TEXT NOT NULL,
    "recordingId" TEXT NOT NULL,
    "seq" INTEGER NOT NULL,
    "sha256" TEXT NOT NULL,
    "prevSha256" TEXT NOT NULL,
    "bytes" INTEGER NOT NULL,
    "frames" INTEGER NOT NULL,
    "startMs" INTEGER NOT NULL,
    "endMs" INTEGER NOT NULL,
    "statement" TEXT NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "stored" BOOLEAN NOT NULL DEFAULT true,
    CONSTRAINT "SessionRecordingSegment_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SessionRecordingSegment_bounds" CHECK ("seq" >= 0 AND "bytes" > 0 AND "bytes" <= 4194304 AND "frames" > 0 AND "startMs" <= "endMs")
);
CREATE UNIQUE INDEX "SessionRecordingSegment_recordingId_seq_key" ON "SessionRecordingSegment"("recordingId", "seq");
ALTER TABLE "SessionRecordingSegment" ADD CONSTRAINT "SessionRecordingSegment_recordingId_fkey" FOREIGN KEY ("recordingId") REFERENCES "SessionRecording"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "SessionRecordingAccess" (
    "id" TEXT NOT NULL,
    "recordingId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "SessionRecordingAccess_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SessionRecordingAccess_kind" CHECK ("kind" IN ('view', 'download'))
);
CREATE INDEX "SessionRecordingAccess_recordingId_userId_idx" ON "SessionRecordingAccess"("recordingId", "userId");
ALTER TABLE "SessionRecordingAccess" ADD CONSTRAINT "SessionRecordingAccess_recordingId_fkey" FOREIGN KEY ("recordingId") REFERENCES "SessionRecording"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "SessionRecordingSetting" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "mode" TEXT NOT NULL,
    "retentionDays" INTEGER NOT NULL,
    "fps" INTEGER NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "updatedById" TEXT,
    CONSTRAINT "SessionRecordingSetting_pkey" PRIMARY KEY ("customerId"),
    CONSTRAINT "SessionRecordingSetting_bounds" CHECK ("mode" IN ('off', 'all', 'unattended') AND "retentionDays" BETWEEN 7 AND 400 AND "fps" BETWEEN 1 AND 5)
);

CREATE TABLE "SessionRecordingDeviceKey" (
    "endpointId" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "pinnedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "recordingId" TEXT NOT NULL,
    CONSTRAINT "SessionRecordingDeviceKey_pkey" PRIMARY KEY ("endpointId")
);
