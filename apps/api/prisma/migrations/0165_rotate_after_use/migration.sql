-- 0.194 (§182): rotate after use. The remote access policy gains a second
-- setting, rotateAfterUseHours: how long after the permanent RustDesk password
-- was last handed out the sweep stages a rotation (0 off, 1–72 hours, null
-- inherits from the next level up). remote-access/rotate-after-use.ts.
--
-- A row may now set either setting alone, so the fallback may be null too
-- (inherited); at least one of the two must be set.

ALTER TABLE "RemoteAccessPolicy" ALTER COLUMN "passwordFallback" DROP NOT NULL;
ALTER TABLE "RemoteAccessPolicy" ADD COLUMN "rotateAfterUseHours" INTEGER;

-- 0147's value CHECK stays as written: NULL passes it, anything else must be
-- 'allowed' or 'off'.
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_rotateAfterUseHours"
  CHECK ("rotateAfterUseHours" IS NULL OR ("rotateAfterUseHours" BETWEEN 0 AND 72));
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_sets_something"
  CHECK ("passwordFallback" IS NOT NULL OR "rotateAfterUseHours" IS NOT NULL);

-- Nothing changes on upgrade: every server-wide and customer policy that
-- exists is set explicitly to off (0). A site's existing policy inherits its
-- customer's. Only a customer with no policy of its own, under no server-wide
-- one, takes the default (24 hours), and such a customer does not hand the
-- password out at all unless someone allows the fallback.
UPDATE "RemoteAccessPolicy" SET "rotateAfterUseHours" = 0 WHERE "scope" IN ('global', 'business');
