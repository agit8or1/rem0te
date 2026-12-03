-- 0.116 Encore: bounded retry of actions that are safe to repeat (roadmap 2.2, §110).
--
-- A job the approvers allowed to retry carries retryMax (1 or 2). Each retry
-- is its own job, pointing at that root job (retryOfId) with its attempt
-- number for the computers it names. A retry never allows retries of its own.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ACTION_RETRY_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ACTION_RETRY_REFUSED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ACTION_RETRY_EXHAUSTED';

ALTER TABLE "ActionJob"
  ADD COLUMN "retryMax" INTEGER,
  ADD COLUMN "retryOfId" TEXT,
  ADD COLUMN "retryAttempt" INTEGER;
ALTER TABLE "ActionJob"
  ADD CONSTRAINT "ActionJob_retryOf_fkey" FOREIGN KEY ("retryOfId") REFERENCES "ActionJob"("id") ON DELETE SET NULL ON UPDATE CASCADE,
  ADD CONSTRAINT "ActionJob_retryMax_check" CHECK ("retryMax" IS NULL OR "retryMax" BETWEEN 1 AND 2),
  ADD CONSTRAINT "ActionJob_retryAttempt_check" CHECK ("retryAttempt" IS NULL OR "retryAttempt" BETWEEN 1 AND 2),
  ADD CONSTRAINT "ActionJob_retry_shape_check" CHECK (
    ("retryOfId" IS NULL AND "retryAttempt" IS NULL)
    OR ("retryOfId" IS NOT NULL AND "retryAttempt" IS NOT NULL AND "retryMax" IS NULL)
  );
CREATE INDEX "ActionJob_retryOfId_idx" ON "ActionJob"("retryOfId");

-- One decision per finished target: retried (by which job), refused by the
-- signer or the portal's checks, or out of retries. Written once, by a
-- conditional update from NULL, so two sweeps never retry the same target.
ALTER TABLE "ActionTarget"
  ADD COLUMN "retryState" TEXT,
  ADD COLUMN "retryJobId" TEXT,
  ADD COLUMN "retryNote" TEXT,
  ADD COLUMN "retryAt" TIMESTAMP(3);
ALTER TABLE "ActionTarget"
  ADD CONSTRAINT "ActionTarget_retryState_check" CHECK ("retryState" IS NULL OR "retryState" IN ('claimed', 'requested', 'refused', 'exhausted')),
  ADD CONSTRAINT "ActionTarget_retry_shape_check" CHECK (
    ("retryState" IS NULL AND "retryJobId" IS NULL AND "retryAt" IS NULL)
    OR ("retryState" = 'requested' AND "retryJobId" IS NOT NULL AND "retryAt" IS NOT NULL)
    OR ("retryState" IN ('claimed', 'refused', 'exhausted') AND "retryJobId" IS NULL AND "retryAt" IS NOT NULL)
  ),
  ADD CONSTRAINT "ActionTarget_retryNote_check" CHECK ("retryNote" IS NULL OR char_length("retryNote") <= 300);
