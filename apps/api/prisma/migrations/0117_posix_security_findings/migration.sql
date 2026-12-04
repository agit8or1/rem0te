-- 0.126: macOS and Linux security checks in the read-only agents
-- (sec.assessment-posix, §119).
--
-- The read-only Linux and macOS agents report a closed set of security facts
-- with their inventory pass, and the portal judges them into the same
-- EndpointSecurityFinding rows as Windows' (security-center/controls.ts, the
-- mac.* and linux.* controls). The one database change is the closed list of
-- collection methods: inventory_v1 joins palette_v1 and baseline_v1, in
-- controls.ts METHODS' order. Nothing else about a finding changes: the same
-- statuses, severities, categories, triggers and owner.
ALTER TABLE "EndpointSecurityFinding" DROP CONSTRAINT "EndpointSecurityFinding_method_check";
ALTER TABLE "EndpointSecurityFinding" ADD CONSTRAINT "EndpointSecurityFinding_method_check" CHECK ("method" IN ('palette_v1', 'baseline_v1', 'inventory_v1'));
