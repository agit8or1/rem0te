-- 0.245 (§242, pm.feature-upgrade-policy): a feature upgrade policy (Windows
-- 10 to 11, or to a later Windows 11 release) is a separate, explicit kind of
-- patch policy. Its signed document names the target release and only the
-- Upgrades classification; no ordinary policy may name that class. Additive:
-- one column, defaulting every existing row to an ordinary policy, held to
-- the two kinds, and a feature upgrade policy is never a series revision
-- (company-wide and assignable policies patch; they never upgrade).
ALTER TABLE "PatchPolicy" ADD COLUMN "kind" TEXT NOT NULL DEFAULT 'patch';
ALTER TABLE "PatchPolicy" ADD CONSTRAINT "PatchPolicy_kind_check" CHECK ("kind" IN ('patch', 'feature_upgrade'));
ALTER TABLE "PatchPolicy" ADD CONSTRAINT "PatchPolicy_feature_upgrade_not_series" CHECK ("kind" = 'patch' OR "seriesId" IS NULL);
CREATE INDEX "PatchPolicy_customerId_kind_idx" ON "PatchPolicy"("customerId", "kind");
