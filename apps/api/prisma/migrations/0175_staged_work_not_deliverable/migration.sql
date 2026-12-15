-- 0.210 (§205, sec.standard-agent-undeliverable-staging): work staged for a
-- read-only standard agent that can never be delivered.
--
-- A rollout job open on a computer that runs the standard agent is moved to
-- SKIPPED with the reason 'standard_agent_read_only' by the API
-- (UpdateRolloutService.skipUndeliverable), which writes one audit row per
-- rollout with this action. Nothing is rewritten here: SQL could not write
-- the sealed audit entry.
ALTER TYPE "ActivityAction" ADD VALUE 'STAGED_WORK_NOT_DELIVERABLE';
