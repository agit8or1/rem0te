-- 0.101 (UX P0-6): which dashboard panels a person sees. Presentation only:
-- it grants nothing, and a panel the overview sends as null (no permission) is
-- never drawn whatever it says. The closed lists are
-- apps/api/src/navigation/model.ts DASHBOARD_LAYOUTS and DASHBOARD_PANELS,
-- word for word and in order (§96).
ALTER TABLE "UserNavPreference" ADD COLUMN "dashboardLayout" TEXT NOT NULL DEFAULT 'role';
ALTER TABLE "UserNavPreference" ADD COLUMN "dashboardPanels" TEXT[] DEFAULT ARRAY[]::TEXT[];
ALTER TABLE "UserNavPreference" ADD CONSTRAINT "UserNavPreference_dashboardLayout_check" CHECK ("dashboardLayout" IN ('role', 'technician', 'owner', 'custom'));
ALTER TABLE "UserNavPreference" ADD CONSTRAINT "UserNavPreference_dashboardPanels_check" CHECK (COALESCE("dashboardPanels", ARRAY[]::TEXT[]) <@ ARRAY['queue', 'attention', 'customers', 'in-progress', 'patch', 'recent-alerts', 'activity', 'recent-devices', 'map']::TEXT[] AND COALESCE(cardinality("dashboardPanels"), 0) <= 9);
