-- 0.207 (§201, sec.offboarding-rotation): rotation after access is revoked.
--
-- Two audit actions and nothing else. No column holds a password, a digest
-- or a secret: the rotation itself is the existing staging on RustdeskNode
-- (pendingPassword, sealed), and its state is read from the device's own
-- acknowledgement (rotationAckAt) and these rows.
--
--   ENDPOINT_CREDENTIAL_ROTATION_FAILED  the authenticated device sent a
--     confirm-rotation whose digest did not match the staged password (or the
--     staged password could not be opened). Metadata: the reason only.
--   ACCESS_REVOCATION_ROTATIONS  after a person lost access, which devices
--     had a rotation staged, failed, were held by a remote pause or could not
--     be rotated. Metadata: ids and the trigger only.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ENDPOINT_CREDENTIAL_ROTATION_FAILED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ACCESS_REVOCATION_ROTATIONS';
