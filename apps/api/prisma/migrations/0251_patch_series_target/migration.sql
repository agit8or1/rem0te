-- 0.304 (pm.patch-policy-group-assignment, the owner's decision of
-- 2026-12-27): a Windows patch policy series may cover a device group, a tag
-- or a site. Like 'business' and 'assigned' it never signs or widens
-- anything: the sweep copies the target's current members into a proposed
-- revision, approved as usual, and a change of members is a new revision.
-- targetId is the group's or site's id, or the tag's text; set exactly for
-- the three new scopes. At most one active series per target.
ALTER TABLE "PatchPolicySeries" ADD COLUMN "targetId" TEXT;
ALTER TABLE "PatchPolicySeries" DROP CONSTRAINT "PatchPolicySeries_scope";
ALTER TABLE "PatchPolicySeries" ADD CONSTRAINT "PatchPolicySeries_scope" CHECK ("scope" IN ('business', 'assigned', 'group', 'tag', 'site'));
ALTER TABLE "PatchPolicySeries" ADD CONSTRAINT "PatchPolicySeries_target"
  CHECK (("scope" IN ('group', 'tag', 'site')) = ("targetId" IS NOT NULL) AND ("targetId" IS NULL OR length("targetId") BETWEEN 1 AND 64));
CREATE UNIQUE INDEX "PatchPolicySeries_one_per_target" ON "PatchPolicySeries"("customerId", "scope", "targetId") WHERE "targetId" IS NOT NULL AND "status" = 'active';
