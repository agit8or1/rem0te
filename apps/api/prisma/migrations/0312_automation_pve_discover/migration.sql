-- 0.311 (pm.pve-discovery-schedule, §316): an automation policy may be a
-- standing schedule of linux.pve.discover@1, the read-only Proxmox VE
-- discovery from one node (task kind 'pve_discover'). It is the only Linux
-- worker action a standing approval may sign; the signer never activates it
-- in direct mode.
ALTER TABLE "AutomationPolicy" DROP CONSTRAINT "AutomationPolicy_taskKind_check";
ALTER TABLE "AutomationPolicy" ADD CONSTRAINT "AutomationPolicy_taskKind_check" CHECK ("taskKind" IN ('script', 'software', 'restart', 'pve_discover'));
