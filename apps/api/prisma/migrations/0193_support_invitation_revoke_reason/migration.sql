-- 0.246.1 (§245, ra.support-invitations-revoke-reason-shown): why an
-- invitation was revoked, on the row, so the invitations list can say it
-- without reading the audit log. Written in the same conditional update as
-- status REVOKED, inside the transaction that writes the
-- SUPPORT_INVITATION_REVOKED audit row (SupportInvitationsService.step).
--
-- No backfill: a row revoked before this migration keeps NULL and the list
-- shows it as Revoked with no reason. Nothing is inferred for it.
ALTER TABLE "SupportInvitation" ADD COLUMN "revokeReason" TEXT;
ALTER TABLE "SupportInvitation" ADD COLUMN "revokeTrigger" TEXT;

-- The database holds the same vocabulary as the service: three reasons, a
-- reason only on a revoked row, and a trigger (the access-loss path, a short
-- snake_case word) only with offboarding or a loss of access.
ALTER TABLE "SupportInvitation"
  ADD CONSTRAINT "SupportInvitation_revoke_reason" CHECK ("revokeReason" IS NULL OR ("revokeReason" IN ('manual', 'offboarding', 'access_lost') AND "status" = 'REVOKED')),
  ADD CONSTRAINT "SupportInvitation_revoke_trigger" CHECK ("revokeTrigger" IS NULL OR ("revokeReason" IN ('offboarding', 'access_lost') AND "revokeTrigger" ~ '^[a-z_]{1,64}$'));
