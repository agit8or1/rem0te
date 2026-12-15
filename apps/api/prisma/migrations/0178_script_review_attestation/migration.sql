-- 0.213 (§208, sec.script-review-attestation): the independent reviewer of a
-- version that needs one signs their approval with their passkey, on the
-- approval signer's own page, over the version's content hash, its id and
-- the decision. The portal stores the assertion here and forwards it with
-- the proposal; the signer verifies it against its own roster, so a portal
-- (or a database) that lies about who reviewed a script cannot make the
-- reviewer's authenticator sign. Nothing here is believed by the signer.
--
-- One row per (version, reviewer): PENDING while the signer's page waits for
-- the passkey, ATTESTED once the portal has read the assertion back. An
-- attested row never changes; it is deleted only with its version.

CREATE TABLE "ScriptReviewAttestation" (
    "id" TEXT NOT NULL,
    "scriptVersionId" TEXT NOT NULL,
    "reviewerId" TEXT NOT NULL,
    "contentSha256" TEXT NOT NULL,
    "requestId" TEXT NOT NULL,
    "attestUrl" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'PENDING',
    "evidence" JSONB,
    "credentialFingerprint" TEXT,
    "attestedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ScriptReviewAttestation_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ScriptReviewAttestation_status_check" CHECK ("status" IN ('PENDING', 'ATTESTED')),
    CONSTRAINT "ScriptReviewAttestation_requestId_check" CHECK ("requestId" ~ '^[a-f0-9]{32}$'),
    CONSTRAINT "ScriptReviewAttestation_attested_check" CHECK ("status" <> 'ATTESTED' OR ("evidence" IS NOT NULL AND "attestedAt" IS NOT NULL))
);
CREATE UNIQUE INDEX "ScriptReviewAttestation_requestId_key" ON "ScriptReviewAttestation"("requestId");
CREATE UNIQUE INDEX "ScriptReviewAttestation_scriptVersionId_reviewerId_key" ON "ScriptReviewAttestation"("scriptVersionId", "reviewerId");
ALTER TABLE "ScriptReviewAttestation" ADD CONSTRAINT "ScriptReviewAttestation_scriptVersionId_fkey" FOREIGN KEY ("scriptVersionId") REFERENCES "ScriptVersion"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Written only for a version that needs an independent review, by someone
-- who contributed none of it, over its own content hash; once attested,
-- never changed.
CREATE OR REPLACE FUNCTION rem0te_script_review_attestation_guard() RETURNS trigger AS $$
DECLARE v RECORD;
BEGIN
  IF TG_OP = 'UPDATE' AND OLD."status" = 'ATTESTED' THEN
    RAISE EXCEPTION 'an attested script review cannot be changed (0178)';
  END IF;
  SELECT "authorId", "contributorIds", "contentSha256", "reviewRequired" INTO v FROM "ScriptVersion" WHERE "id" = NEW."scriptVersionId";
  IF NOT FOUND OR NOT v."reviewRequired" THEN
    RAISE EXCEPTION 'a review attestation is only for a version that needs an independent review (0178)';
  END IF;
  IF NEW."contentSha256" <> v."contentSha256" THEN
    RAISE EXCEPTION 'a review attestation names its version''s own content hash (0178)';
  END IF;
  IF NEW."reviewerId" = v."authorId" OR NEW."reviewerId" = ANY (v."contributorIds") OR NEW."reviewerId" = 'rem0te-auto-approval' THEN
    RAISE EXCEPTION 'a review attestation is made by someone who contributed none of the content (0178)';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW."scriptVersionId" <> OLD."scriptVersionId" OR NEW."reviewerId" <> OLD."reviewerId") THEN
    RAISE EXCEPTION 'a review attestation stays with its version and reviewer (0178)';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER "ScriptReviewAttestation_guard" BEFORE INSERT OR UPDATE ON "ScriptReviewAttestation"
  FOR EACH ROW EXECUTE FUNCTION rem0te_script_review_attestation_guard();

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_REVIEW_ATTESTATION_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_REVIEW_ATTESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_ALLOWLIST_ORPHAN_REVOKED';
