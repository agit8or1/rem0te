-- Customer onboarding checklist (0.104, UX P1-11): which optional steps were
-- skipped for a customer, and when the checklist was put away. Only the
-- optional steps of apps/api/src/onboarding/onboarding-steps.ts
-- (OPTIONAL_ONBOARDING_STEPS, in that order) may appear. Reset clears both.
ALTER TABLE "Customer" ADD COLUMN "onboardingSkipped" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE "Customer" ADD COLUMN "onboardingDismissedAt" TIMESTAMP(3);

ALTER TABLE "Customer" ADD CONSTRAINT "Customer_onboardingSkipped_check"
  CHECK ("onboardingSkipped" <@ ARRAY['site', 'groups']::TEXT[]
         AND cardinality("onboardingSkipped") <= 2);

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ONBOARDING_CHANGED';
