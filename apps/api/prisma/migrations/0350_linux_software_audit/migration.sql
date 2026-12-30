-- 0.315.0 (pm.linux-new-package-install, §324; the owner's decision of
-- 2026-12-28): installing one package that is not installed, or removing one,
-- on a Linux device (linux.software.install@1 / uninstall@1) is audited when
-- it is requested. The plan and its result are the action job's own.
ALTER TYPE "ActivityAction" ADD VALUE 'LINUX_SOFTWARE_REQUESTED';
