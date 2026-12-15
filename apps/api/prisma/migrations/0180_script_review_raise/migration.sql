-- 0.216 (§211, sec.script-risk-relabel-signer): the approval signer no longer
-- takes the portal's risk label on trust. It runs the library's own static
-- checks over a proposal's bytes (actions/script-run.ts classifyContentRisk)
-- and remembers every content hash it has seen declared or classified high,
-- and treats such a proposal as high risk whatever label it carries.
--
-- The library asks for the same: a version whose content has a danger finding
-- needs an independent review whatever risk it was declared
-- (definition.ts reviewReason, 'high_risk_patterns'). Those rules are line
-- patterns in TypeScript that SQL cannot run, so the service sets the flag
-- when it writes a version, and raises it at start-up on versions written
-- before this release (ScriptLibraryService.raisePatternReviews, audited as
-- SCRIPT_VERSION_REVIEW_RAISED).
--
-- 0172's guard fixed "reviewRequired" when a version is written. It now lets
-- the flag be RAISED (false to true), never lowered: raising asks for more
-- review, which nothing can use to run less-reviewed code. Everything else
-- the guard refused, it still refuses: a version written with less than
-- rem0te_script_review_required, any lowering, and an automatic or
-- self-reviewed approval of a version that needs review. Nothing already
-- approved is revoked: a raised version keeps its status and any allowlist
-- entry, and is countersigned through 0172's ScriptCountersign as before.

CREATE OR REPLACE FUNCTION rem0te_script_version_review_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NOT NEW."reviewRequired" AND rem0te_script_review_required(NEW."id", NEW."scriptId", NEW."version", NEW."risk", NEW."contentSha256") THEN
      RAISE EXCEPTION 'rem0te: script version % needs an independent review (high risk, high-risk content, or a lowered risk)', NEW."id" USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW."reviewRequired" IS DISTINCT FROM OLD."reviewRequired" AND NOT (NEW."reviewRequired" AND NOT OLD."reviewRequired") THEN
    RAISE EXCEPTION 'rem0te: script version % review requirement is fixed when it is written (it may only be raised)', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW."reviewRequired" AND OLD."status" = 'IN_REVIEW' AND NEW."status" = 'APPROVED' AND (NEW."autoApproved" OR NEW."selfReviewed") THEN
    RAISE EXCEPTION 'rem0te: script version % needs an independent review; it is not approved automatically or by its author', OLD."id" USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SCRIPT_VERSION_REVIEW_RAISED';
