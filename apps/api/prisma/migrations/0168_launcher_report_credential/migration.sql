-- 0.200.0 (§195): the desktop launcher's report credential
-- (ra.launcher-transport-report, docs/connecting.md "What the launcher
-- reports").
--
-- Until now the launcher authenticated only with its single-use launcher
-- token, which it spends on redemption, so it could report nothing after
-- that: the timeline said "the launcher redeemed its link" and no more.
-- Redemption now also hands it a report credential: 32 random bytes, of which
-- only the SHA-256 is stored here, on the launcher token's own row. The row
-- is bound to exactly one support session (supportSessionId is unique), so
-- the credential is too. It is written in the same conditional update that
-- spends the launcher token, it lives five minutes from that moment, and it
-- is accepted only by POST /launcher/report, for that session's stage
-- reports, from the same closed reason lists as the Connect script.
ALTER TABLE "LauncherToken" ADD COLUMN "reportTokenHash" TEXT;
ALTER TABLE "LauncherToken" ADD COLUMN "reportExpiresAt" TIMESTAMP(3);
CREATE UNIQUE INDEX "LauncherToken_reportTokenHash_key" ON "LauncherToken"("reportTokenHash");

-- A report credential exists only on a spent token that names a session, and
-- never outlives five minutes from the spend.
ALTER TABLE "LauncherToken" ADD CONSTRAINT "LauncherToken_report_bounded" CHECK (
  "reportTokenHash" IS NULL
  OR (
    "supportSessionId" IS NOT NULL
    AND "usedAt" IS NOT NULL
    AND "reportExpiresAt" IS NOT NULL
    AND "reportExpiresAt" <= "usedAt" + interval '5 minutes'
  )
);

-- What the launcher saw of the RustDesk process it started, for a few seconds:
-- still running, or exited (with its exit code when the OS gave one). A fact
-- for the timeline, never a state, and only ever from the launcher.
ALTER TABLE "SupportSessionEvent" ADD CONSTRAINT "SupportSessionEvent_client_process_listed" CHECK (
  "event" <> 'client_process_observed'
  OR (
    "source" = 'launcher'
    AND "applied" = false
    AND "metadata" IS NOT NULL
    AND "metadata"->>'process' IN ('running', 'exited')
  )
);
