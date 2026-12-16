-- Device-secret rotation without re-enrolling (§198, sec.agent-device-secret-rotation).
--
-- Every column holds a time, an id, a protocol number or a SHA-256 digest;
-- none holds a secret. The swap itself is one conditional UPDATE in
-- EnrollmentService.confirmSecretRotation (pendingSecretHash must still be the
-- digest of the secret presented, and agentSecretHash the one it replaces).

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ENDPOINT_DEVICE_SECRET_ROTATION_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ENDPOINT_DEVICE_SECRET_ROTATION_CANCELED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ENDPOINT_DEVICE_SECRET_ROTATION_PROPOSED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ENDPOINT_DEVICE_SECRET_ROTATED';

ALTER TABLE "RustdeskNode"
  ADD COLUMN "secretRotationRequestedAt" TIMESTAMP(3),
  ADD COLUMN "secretRotationRequestedById" TEXT,
  ADD COLUMN "pendingSecretHash" TEXT,
  ADD COLUMN "pendingSecretAt" TIMESTAMP(3),
  ADD COLUMN "retiredSecretHash" TEXT,
  ADD COLUMN "retiredSecretSeenAt" TIMESTAMP(3),
  ADD COLUMN "secretRotationProtocol" INTEGER;

-- A digest is 64 lowercase hex characters, a proposal exists only while a
-- rotation is asked for, and a request names who asked.
ALTER TABLE "RustdeskNode"
  ADD CONSTRAINT "RustdeskNode_pending_secret_digest" CHECK ("pendingSecretHash" IS NULL OR "pendingSecretHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "RustdeskNode_retired_secret_digest" CHECK ("retiredSecretHash" IS NULL OR "retiredSecretHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "RustdeskNode_pending_secret_requested" CHECK ("pendingSecretHash" IS NULL OR ("secretRotationRequestedAt" IS NOT NULL AND "pendingSecretAt" IS NOT NULL)),
  ADD CONSTRAINT "RustdeskNode_secret_rotation_requester" CHECK (("secretRotationRequestedAt" IS NULL) = ("secretRotationRequestedById" IS NULL));
