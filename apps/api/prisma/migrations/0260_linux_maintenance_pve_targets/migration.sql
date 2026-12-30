-- 0.306 (pm.linux-schedule-proxmox-targets): a Linux maintenance assignment
-- may name a Proxmox VE cluster, node or container (ranks 5 to 7, reserved
-- in 0.260 between group and device). Each applies to the Linux devices of
-- Proxmox guests linked to their own worker (Method A): every guest of the
-- cluster, the guests now on the node, the one container. Like a site, none
-- carries a priority (a device is in one cluster, on one node, at most).
ALTER TABLE "LinuxMaintenanceAssignment" DROP CONSTRAINT "LinuxMaintenanceAssignment_kind_check";
ALTER TABLE "LinuxMaintenanceAssignment" ADD CONSTRAINT "LinuxMaintenanceAssignment_kind_check"
  CHECK ("targetKind" IN ('customer', 'site', 'tag', 'group', 'cluster', 'node', 'container', 'endpoint'));
