-- 0.219 (§214, sec.windows-relay-repin): an administrator at a signed Windows
-- computer moved its relay pin with `rem0te-agent.exe repin`. The agent says
-- so in the last result its heartbeat reports, and the portal records the
-- first heartbeat that carries it. The computer's own report: the portal
-- cannot ask for or cause a re-pin.
ALTER TYPE "ActivityAction" ADD VALUE 'AGENT_RELAY_REPINNED';
