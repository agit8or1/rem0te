-- 0.250 (§251, dm.windows-agent-removal-console): removing the Windows agent
-- from the console, as the approved action windows.agent.remove@1. The agent
-- reports that it is starting, with what it will remove, before it removes
-- anything; the portal keeps that report here, apart from the target's
-- result, because the outcome comes later in the agent's last report (POST
-- /enrollment/agent-removed with the job id) or, if that never arrives, is
-- recorded as unknown. Additive: two nullable columns, no default, no
-- backfill. Only windows.agent.remove targets ever have them set.
ALTER TABLE "ActionTarget" ADD COLUMN "removalStartedAt" TIMESTAMP(3);
ALTER TABLE "ActionTarget" ADD COLUMN "removalPlan" JSONB;
