-- The rotate-after-use queue (0.205, §199, sec.rotation-queue-fairness).
--
-- Until 0.205 the sweep read the 200 oldest releases and only then dropped
-- the ones it would not rotate (Linux and macOS, not yet due, policy off,
-- held by a pause). Two hundred of those sorting first starved every
-- computer behind them for good. The sweep now filters in the database what
-- the database can decide, and visits the rest in id order from a persistent
-- cursor that wraps, so every computer is reached within bounded passes.
--
-- No column here holds a password.

CREATE TABLE "RotateAfterUseJob" (
  "nodeId"        TEXT NOT NULL,
  "endpointId"    TEXT NOT NULL,
  "disclosedAt"   TIMESTAMP(3) NOT NULL,
  "state"         TEXT NOT NULL,
  "attempts"      INTEGER NOT NULL DEFAULT 0,
  "lastError"     TEXT,
  "lastAttemptAt" TIMESTAMP(3),
  "nextAttemptAt" TIMESTAMP(3),
  "stagedAt"      TIMESTAMP(3),
  "updatedAt"     TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RotateAfterUseJob_pkey" PRIMARY KEY ("nodeId"),
  CONSTRAINT "RotateAfterUseJob_state" CHECK ("state" IN ('staged', 'retrying', 'failed', 'held')),
  -- remote-access/rotation-queue.ts ROTATE_AFTER_USE_MAX_ATTEMPTS
  CONSTRAINT "RotateAfterUseJob_attempts" CHECK ("attempts" >= 0 AND "attempts" <= 5),
  CONSTRAINT "RotateAfterUseJob_error_len" CHECK ("lastError" IS NULL OR length("lastError") <= 200),
  -- A retry always says when; nothing else waits.
  CONSTRAINT "RotateAfterUseJob_retry_when" CHECK (("state" = 'retrying') = ("nextAttemptAt" IS NOT NULL)),
  CONSTRAINT "RotateAfterUseJob_staged_when" CHECK ("state" <> 'staged' OR "stagedAt" IS NOT NULL)
);
CREATE UNIQUE INDEX "RotateAfterUseJob_endpointId_key" ON "RotateAfterUseJob"("endpointId");
CREATE INDEX "RotateAfterUseJob_state_idx" ON "RotateAfterUseJob"("state");
ALTER TABLE "RotateAfterUseJob" ADD CONSTRAINT "RotateAfterUseJob_nodeId_fkey" FOREIGN KEY ("nodeId") REFERENCES "RustdeskNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "RotateAfterUseJob" ADD CONSTRAINT "RotateAfterUseJob_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "RotateAfterUseSweep" (
  "id"          TEXT NOT NULL,
  "cursor"      TEXT NOT NULL DEFAULT '',
  "passes"      INTEGER NOT NULL DEFAULT 0,
  "wraps"       INTEGER NOT NULL DEFAULT 0,
  "leaseOwner"  TEXT,
  "leaseUntil"  TIMESTAMP(3),
  "lastRunAt"   TIMESTAMP(3),
  "lastWrapAt"  TIMESTAMP(3),
  "lastScanned" INTEGER NOT NULL DEFAULT 0,
  "lastStaged"  INTEGER NOT NULL DEFAULT 0,
  "lastHeld"    INTEGER NOT NULL DEFAULT 0,
  "lastFailed"  INTEGER NOT NULL DEFAULT 0,
  "lastNotDue"  INTEGER NOT NULL DEFAULT 0,
  "updatedAt"   TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RotateAfterUseSweep_pkey" PRIMARY KEY ("id"),
  -- One row: there is one sweep.
  CONSTRAINT "RotateAfterUseSweep_one" CHECK ("id" = 'rotate_after_use'),
  CONSTRAINT "RotateAfterUseSweep_lease" CHECK (("leaseOwner" IS NULL) = ("leaseUntil" IS NULL))
);
INSERT INTO "RotateAfterUseSweep" ("id") VALUES ('rotate_after_use') ON CONFLICT DO NOTHING;
