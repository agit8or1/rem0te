-- 0.322 (§340; the owner's decision of 2026-12-30; docs/sign-in.md):
-- "Confirm it is you" asks by default on a NEW installation for four
-- functions: revealing a device password (credential.reveal), creating an API
-- key (apikey.create), changing a customer's event-collection policy
-- (monitoring.eventcollect) and activating a temporary technician grant
-- (temporary.activate, split in 0.322 from temporary.access, which keeps
-- deciding a request). confirm-catalog.ts carries the new defaults.
--
-- An installation that is UPGRADED must not change behaviour silently. A key
-- with no ConfirmPolicy row takes its catalog default, so without this
-- migration each of the four would start asking on upgrade. Here, only where
-- the installation already has users (it is in use; a fresh database has
-- none when migrations run, before the seed or setup creates the first
-- account), each key with no row gets an explicit row holding the value it
-- had before 0.322:
--   credential.reveal, apikey.create, monitoring.eventcollect: 'off' (their
--     catalog default until 0.322);
--   temporary.activate: what temporary.access said, since that key governed
--     activation until 0.322 ('ask' if a row said anything but exactly 'off',
--     as review.ts reads a row; 'off' when there was no row).
-- A row that already exists is never changed (ON CONFLICT DO NOTHING). A
-- Platform Admin can turn any of them to ask under Settings -> Confirm it is
-- you. Like 0071's, these INSERTs are not audited (CONFIRM_POLICY_CHANGED):
-- 0.322's changelog records them as an upgrade note.
INSERT INTO "ConfirmPolicy" ("key", "value", "updatedAt")
SELECT k, 'off', CURRENT_TIMESTAMP
FROM unnest(ARRAY['credential.reveal', 'apikey.create', 'monitoring.eventcollect']) AS k
WHERE EXISTS (SELECT 1 FROM "User")
ON CONFLICT ("key") DO NOTHING;

INSERT INTO "ConfirmPolicy" ("key", "value", "updatedAt")
SELECT 'temporary.activate',
       COALESCE((SELECT CASE WHEN "value" = 'off' THEN 'off' ELSE 'ask' END FROM "ConfirmPolicy" WHERE "key" = 'temporary.access'), 'off'),
       CURRENT_TIMESTAMP
WHERE EXISTS (SELECT 1 FROM "User")
ON CONFLICT ("key") DO NOTHING;
