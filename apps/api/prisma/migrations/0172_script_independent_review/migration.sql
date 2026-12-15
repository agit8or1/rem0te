-- 0.206 (§200, sec.script-high-risk-review and sec.script-proposal-queue):
-- independent review for high-risk scripts, the owner's decision of
-- 2026-12-15, which partly reverses 0.197's (2026-12-13).
--
-- 1. "reviewRequired": this version may not be approved automatically, nor
--    self-reviewed in direct mode. Someone who contributed none of its
--    content approves it, over the content hash they saw. It is fixed when
--    the version is written and never changes. It is true when:
--      - the version is declared high risk;
--      - the same content (its SHA-256) was declared high risk in any
--        version, so re-saving high-risk content as low does not dodge it;
--      - the script has a version declared high risk and no version after
--        the newest of those has been independently approved, so lowering a
--        script's risk from high takes a second person once.
--    Low and medium risk are otherwise approved automatically on save, as
--    0.197 decided. The service computes the same rule
--    (script-library/definition.ts reviewReason); the trigger below refuses
--    a version written with less.
--
-- Nothing already approved is revoked or rewritten here. Versions that were
-- approved automatically (or self-reviewed in direct mode) before this
-- release and now count as needing review keep their status and any
-- allowlist entry, so what runs today keeps running; they are marked, shown
-- as "not independently reviewed", never proposed automatically again, and
-- an independent reviewer may countersign them (2).

ALTER TABLE "ScriptVersion" ADD COLUMN "reviewRequired" BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX "ScriptVersion_contentSha256_idx" ON "ScriptVersion"("contentSha256");

-- 2. A countersignature: an independent review of a version that was already
--    approved without one (automatically, or a self-review). APPROVED is
--    final (0035), so the review is its own row: who, when, the hash they
--    saw, their note. Written once, never changed, deleted only with its
--    version.
CREATE TABLE "ScriptCountersign" (
    "scriptVersionId" TEXT NOT NULL,
    "reviewerId" TEXT NOT NULL,
    "reviewedSha256" TEXT NOT NULL,
    "note" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ScriptCountersign_pkey" PRIMARY KEY ("scriptVersionId"),
    CONSTRAINT "ScriptCountersign_note_length" CHECK (char_length("note") BETWEEN 3 AND 1000),
    CONSTRAINT "ScriptCountersign_hash_hex" CHECK ("reviewedSha256" ~ '^[0-9a-f]{64}$')
);
ALTER TABLE "ScriptCountersign" ADD CONSTRAINT "ScriptCountersign_scriptVersionId_fkey" FOREIGN KEY ("scriptVersionId") REFERENCES "ScriptVersion"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE OR REPLACE FUNCTION rem0te_script_review_required(p_id TEXT, p_script TEXT, p_version INTEGER, p_risk TEXT, p_sha TEXT) RETURNS BOOLEAN AS $$
  SELECT p_risk = 'high'
    OR EXISTS (SELECT 1 FROM "ScriptVersion" o WHERE o."contentSha256" = p_sha AND o."risk" = 'high' AND o."id" <> p_id)
    OR EXISTS (
      SELECT 1 FROM "ScriptVersion" h
       WHERE h."scriptId" = p_script AND h."risk" = 'high' AND h."version" < p_version
         AND NOT EXISTS (
           SELECT 1 FROM "ScriptVersion" c
            WHERE c."scriptId" = p_script AND c."version" > h."version" AND c."version" < p_version AND c."status" = 'APPROVED'
              AND ((NOT c."autoApproved" AND NOT c."selfReviewed") OR EXISTS (SELECT 1 FROM "ScriptCountersign" k WHERE k."scriptVersionId" = c."id"))
         )
    )
$$ LANGUAGE sql STABLE;

-- The backfill, before the guard exists. Ascending version order does not
-- matter: the rule reads statuses, never other rows' flags.
UPDATE "ScriptVersion" v SET "reviewRequired" = true
 WHERE rem0te_script_review_required(v."id", v."scriptId", v."version", v."risk", v."contentSha256");

CREATE OR REPLACE FUNCTION rem0te_script_version_review_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NOT NEW."reviewRequired" AND rem0te_script_review_required(NEW."id", NEW."scriptId", NEW."version", NEW."risk", NEW."contentSha256") THEN
      RAISE EXCEPTION 'rem0te: script version % needs an independent review (high risk, high-risk content, or a lowered risk)', NEW."id" USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW."reviewRequired" IS DISTINCT FROM OLD."reviewRequired" THEN
    RAISE EXCEPTION 'rem0te: script version % review requirement is fixed when it is written', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW."reviewRequired" AND OLD."status" = 'IN_REVIEW' AND NEW."status" = 'APPROVED' AND (NEW."autoApproved" OR NEW."selfReviewed") THEN
    RAISE EXCEPTION 'rem0te: script version % needs an independent review; it is not approved automatically or by its author', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER "ScriptVersion_review_required" BEFORE INSERT OR UPDATE ON "ScriptVersion"
  FOR EACH ROW EXECUTE FUNCTION rem0te_script_version_review_guard();

CREATE OR REPLACE FUNCTION rem0te_script_countersign_guard() RETURNS trigger AS $$
DECLARE v RECORD;
BEGIN
  IF TG_OP = 'DELETE' THEN
    -- Only with its version (a script removed with its business); never on its own.
    IF EXISTS (SELECT 1 FROM "ScriptVersion" WHERE "id" = OLD."scriptVersionId") THEN
      RAISE EXCEPTION 'rem0te: the countersignature on script version % is kept', OLD."scriptVersionId" USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN OLD;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'rem0te: the countersignature on script version % cannot be changed', OLD."scriptVersionId" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  SELECT * INTO v FROM "ScriptVersion" WHERE "id" = NEW."scriptVersionId" FOR SHARE;
  IF NOT FOUND OR v."status" <> 'APPROVED' OR NOT v."reviewRequired" OR NOT (v."autoApproved" OR v."selfReviewed") THEN
    RAISE EXCEPTION 'rem0te: only a version that needs an independent review and was approved without one is countersigned' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW."reviewedSha256" <> v."contentSha256" THEN
    RAISE EXCEPTION 'rem0te: a countersignature names the version''s own content hash' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW."reviewerId" = v."authorId" OR NEW."reviewerId" = ANY (v."contributorIds") OR NEW."reviewerId" IN ('rem0te-auto-approval', 'rem0te-auto-propose', 'rem0te-starter-catalog') THEN
    RAISE EXCEPTION 'rem0te: a countersignature is by someone who contributed none of the content' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER "ScriptCountersign_guard" BEFORE INSERT OR UPDATE OR DELETE ON "ScriptCountersign"
  FOR EACH ROW EXECUTE FUNCTION rem0te_script_countersign_guard();

-- 3. The automatic proposal queue (sec.script-proposal-queue). One row per
--    version being proposed: the allowlist id and the exact proposal are
--    chosen once and resent verbatim, so a proposal the signer stored but
--    whose answer was lost is recognised (the signer returns the same entry
--    for the same id and bytes) instead of duplicated. A lease keeps two API
--    instances from sending it at once; refusals back off exponentially and
--    stop after a bounded number of attempts, with the last error kept.
CREATE TABLE "ScriptProposalState" (
    "scriptVersionId" TEXT NOT NULL,
    "allowlistId" TEXT NOT NULL,
    "proposal" JSONB NOT NULL,
    "proposedById" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3),
    "lastError" TEXT,
    "lastErrorAt" TIMESTAMP(3),
    "leaseOwner" TEXT,
    "leaseUntil" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ScriptProposalState_pkey" PRIMARY KEY ("scriptVersionId"),
    CONSTRAINT "ScriptProposalState_status" CHECK ("status" IN ('PENDING', 'RECORDED', 'FAILED')),
    CONSTRAINT "ScriptProposalState_allowlist_id" CHECK ("allowlistId" ~ '^[a-f0-9]{32}$'),
    CONSTRAINT "ScriptProposalState_attempts" CHECK ("attempts" >= 0)
);
CREATE UNIQUE INDEX "ScriptProposalState_allowlistId_key" ON "ScriptProposalState"("allowlistId");
CREATE INDEX "ScriptProposalState_status_nextAttemptAt_idx" ON "ScriptProposalState"("status", "nextAttemptAt");
ALTER TABLE "ScriptProposalState" ADD CONSTRAINT "ScriptProposalState_scriptVersionId_fkey" FOREIGN KEY ("scriptVersionId") REFERENCES "ScriptVersion"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Where each sweep stopped, so every candidate gets its turn (fair, in
-- script id order, wrapping round).
CREATE TABLE "ScriptSweepCursor" (
    "name" TEXT NOT NULL,
    "cursor" TEXT NOT NULL DEFAULT '',
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ScriptSweepCursor_pkey" PRIMARY KEY ("name"),
    CONSTRAINT "ScriptSweepCursor_name" CHECK ("name" IN ('propose', 'revoke'))
);

-- The reviewer the signer was told of, so a run's script block names the
-- same person the allowlist entry does (null: before 0.206, the approver).
ALTER TABLE "ScriptAllowlistEntry" ADD COLUMN "reviewedById" TEXT;

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_VERSION_HELD_FOR_REVIEW';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_VERSION_COUNTERSIGNED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_ALLOWLIST_PROPOSAL_FAILED';
