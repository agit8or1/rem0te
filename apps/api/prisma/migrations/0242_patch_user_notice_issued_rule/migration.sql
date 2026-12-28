-- 0.301 (pm.user-deferral-closed-notice-limit): a notice keeps the deferral
-- limit and the deadline rule it was issued under, so a closed notice reads
-- "Deferred 2 of 2" after the policy's setting moved to 3. Written once, at
-- issue (UserNoticeService.gate). Null for a notice issued before 0.301: the
-- console then says the limit is the policy's current one.
ALTER TABLE "PatchUserNotice"
  ADD COLUMN "issuedMaxDeferrals" INTEGER,
  ADD COLUMN "issuedDeadlineHours" INTEGER,
  ADD COLUMN "issuedWhenNotNotified" TEXT;

ALTER TABLE "PatchUserNotice"
  ADD CONSTRAINT "PatchUserNotice_issued_max_deferrals_check" CHECK ("issuedMaxDeferrals" IS NULL OR ("issuedMaxDeferrals" >= 0 AND "issuedMaxDeferrals" <= 10)),
  ADD CONSTRAINT "PatchUserNotice_issued_deadline_hours_check" CHECK ("issuedDeadlineHours" IS NULL OR ("issuedDeadlineHours" >= 1 AND "issuedDeadlineHours" <= 336)),
  ADD CONSTRAINT "PatchUserNotice_issued_when_not_notified_check" CHECK ("issuedWhenNotNotified" IS NULL OR "issuedWhenNotNotified" IN ('proceed', 'hold_until_deadline')),
  -- The three are written together, or (before 0.301) not at all.
  ADD CONSTRAINT "PatchUserNotice_issued_rule_together" CHECK (("issuedMaxDeferrals" IS NULL) = ("issuedDeadlineHours" IS NULL) AND ("issuedMaxDeferrals" IS NULL) = ("issuedWhenNotNotified" IS NULL));
