-- 0.171 (§161): remote support and agent health (ra.remote-health-facts,
-- ra.connect-stages). The rules in words: docs/connecting.md "Three facts,
-- never one" and "What a Connect shows".
--
-- One column. `hbbsSeenAt` is the last time hbbs's own presence answer
-- (the stale sweep's OnlineRequest, enrollment/hbbs-presence.ts) said this
-- computer's RustDesk ID was registered. It is written only by
-- RemoteHealthService.recordPresence, at most once per five minutes per
-- computer, and is evidence of the past only: whether a computer is
-- registered *now* comes from the sweep's latest answer, never from this
-- column, and a missing answer is Unknown.
ALTER TABLE "Endpoint" ADD COLUMN "hbbsSeenAt" TIMESTAMP(3);

-- Failure and transport reasons a Connect script or a technician reports
-- are closed lists (sessions/connect-timeline.ts: LAUNCH_FAILURE_REASONS,
-- TECHNICIAN_FAILURE_REASONS, TRANSPORT_REASONS, in that order). The DTOs
-- refuse anything else; this refuses a row that names another. Rows written
-- before 0.171 carry no reason and pass.
ALTER TABLE "SupportSessionEvent" ADD CONSTRAINT "SupportSessionEvent_reason_listed" CHECK (
  "metadata" IS NULL
  OR NOT ("metadata" ? 'reason')
  OR (
    "event" = 'client_launch_failed'
    AND "metadata"->>'reason' IN ('client_download_failed', 'client_start_failed')
  )
  OR (
    "event" = 'technician_failed'
    AND "metadata"->>'reason' IN ('peer_offline', 'wrong_password', 'consent_declined', 'key_mismatch', 'relay_failed', 'other')
  )
  OR (
    "event" = 'transport_reported'
    AND "metadata"->>'reason' IN ('rendezvous_unreachable', 'relay_unreachable')
  )
);
