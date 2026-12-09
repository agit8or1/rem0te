-- 0.166 (§157, in.invite-accept-flow): an invitation is accepted at
-- /accept-invite, and its token is kept only as a SHA-256.
--
-- Until 0.166 the token sat in "Invitation"."token" in the clear, and nothing
-- consumed it: the console's link and 0.161's emailed link led nowhere. The
-- token is a credential (whoever holds it sets the person's first password),
-- so it is stored the way launcher tokens are: as the hex SHA-256 of the value
-- the link carries.
--
-- Pending invitations are MIGRATED, not dropped: each row's hash is computed
-- here from its own token, then the clear column is removed. A link sent
-- before 0.166 therefore still works, once, until its own expiry, because the
-- API hashes the token the link carries and looks for that hash. There is no
-- transition period in which both forms are accepted, and nothing reads a
-- clear token after this migration.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'USER_INVITE_ACCEPTED';

ALTER TABLE "Invitation" ADD COLUMN "tokenHash" TEXT;
UPDATE "Invitation" SET "tokenHash" = encode(sha256(convert_to("token", 'UTF8')), 'hex');
ALTER TABLE "Invitation" ALTER COLUMN "tokenHash" SET NOT NULL;

DROP INDEX IF EXISTS "Invitation_token_key";
DROP INDEX IF EXISTS "Invitation_token_idx";
ALTER TABLE "Invitation" DROP COLUMN "token";

CREATE UNIQUE INDEX "Invitation_tokenHash_key" ON "Invitation"("tokenHash");

-- Only a lowercase hex SHA-256, never a token.
ALTER TABLE "Invitation" ADD CONSTRAINT "Invitation_tokenHash_sha256"
  CHECK ("tokenHash" ~ '^[0-9a-f]{64}$');
