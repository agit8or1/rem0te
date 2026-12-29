-- 0.240 (§236, dm.windows-agent-removal): an administrator at a Windows
-- computer removed the signed agent with `rem0te-agent.exe uninstall`, and
-- the agent's last report, made with its device secret, says so. Additive:
-- one enum value, no table or column. The computer's record is not changed;
-- archiving or forgetting it stays a separate step in the console.
ALTER TYPE "ActivityAction" ADD VALUE 'AGENT_REMOVED_AT_DEVICE';
