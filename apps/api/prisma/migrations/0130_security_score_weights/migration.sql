-- 0.141 (sec.score-weights, §133): a customer's Security Posture Score
-- weights, and the digest of the weights every daily score row was computed
-- with.
--
-- SecurityScoreWeights is one row per revision, insert-only: the newest
-- revision of a customer is in force, and a customer with none scores with
-- Rem0te's defaults. Written only by SecurityScoreWeightsService. The
-- categories are security-center/score-weights.ts's WEIGHT_CATEGORIES (the
-- posture categories of scores.ts), in order; each is a whole number from 0
-- to 50 and they sum to 100. The critical cap only goes down: 0 to 49.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_SCORE_WEIGHTS_CHANGED';

-- Exactly the nine categories, each a whole number from 0 to 50, summing to
-- 100 (a CHECK cannot hold a subquery, so the rule is this function).
CREATE FUNCTION security_score_weights_valid(c jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
  k text;
  v jsonb;
  total int := 0;
BEGIN
  IF c IS NULL OR jsonb_typeof(c) <> 'object' THEN RETURN false; END IF;
  IF (SELECT array_agg(x ORDER BY x) FROM jsonb_object_keys(c) AS x)
     IS DISTINCT FROM ARRAY['application', 'configuration', 'encryption', 'endpoint_protection', 'hardening', 'identity', 'logging', 'network', 'patching']::text[] THEN
    RETURN false;
  END IF;
  FOR k, v IN SELECT * FROM jsonb_each(c) LOOP
    IF jsonb_typeof(v) <> 'number' OR (v #>> '{}') !~ '^[0-9]{1,2}$' OR (v #>> '{}')::int > 50 THEN RETURN false; END IF;
    total := total + (v #>> '{}')::int;
  END LOOP;
  RETURN total = 100;
END $$;

CREATE TABLE "SecurityScoreWeights" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "revision" INTEGER NOT NULL,
    "categories" JSONB NOT NULL,
    "criticalCap" INTEGER NOT NULL,
    "digest" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SecurityScoreWeights_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityScoreWeights_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityScoreWeights_revision_check" CHECK ("revision" BETWEEN 1 AND 100000),
    CONSTRAINT "SecurityScoreWeights_cap_check" CHECK ("criticalCap" BETWEEN 0 AND 49),
    CONSTRAINT "SecurityScoreWeights_digest_check" CHECK ("digest" ~ '^[0-9a-f]{64}$'),
    -- Exactly the nine categories, each a whole number from 0 to 50, summing to 100.
    CONSTRAINT "SecurityScoreWeights_categories_check" CHECK (security_score_weights_valid("categories"))
);
CREATE UNIQUE INDEX "SecurityScoreWeights_customerId_revision_key" ON "SecurityScoreWeights"("customerId", "revision");

-- A customer's weights belong to that customer's tenant; a revision is never
-- edited, and is deleted only with its customer.
CREATE FUNCTION security_score_weights_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = NEW."customerId" AND c."tenantId" = NEW."tenantId") THEN
      RAISE EXCEPTION 'SecurityScoreWeights: customer % is not in tenant %', NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'SecurityScoreWeights: a revision is never edited; save a new one' USING ERRCODE = 'check_violation';
  END IF;
  IF EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RAISE EXCEPTION 'SecurityScoreWeights: a revision is never deleted' USING ERRCODE = 'check_violation';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER security_score_weights_guard BEFORE INSERT OR UPDATE OR DELETE ON "SecurityScoreWeights"
  FOR EACH ROW EXECUTE FUNCTION security_score_weights_guard();

-- Every daily row from 0.141 names the weights it was scored with. Rows from
-- before keep null, which means Rem0te's defaults: a past day is never
-- rewritten (0114's trigger refuses it), so no back-fill is attempted.
ALTER TABLE "EndpointScoreDaily" ADD COLUMN "weightsDigest" TEXT;
ALTER TABLE "EndpointScoreDaily" ADD CONSTRAINT "EndpointScoreDaily_weights_digest_check"
    CHECK ("weightsDigest" IS NULL OR "weightsDigest" ~ '^[0-9a-f]{64}$');
