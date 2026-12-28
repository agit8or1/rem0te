-- 0.305.1 (linux.worker-identity-across-rotation, §210, §258): the enrolment-
-- identity protocol the Linux management worker reported on its poll. Null
-- for a worker before 0.305 (and every computer without one). A Linux
-- heartbeat's own report is honoured only when a worker that has polled
-- reports it too (enrolment-identity.ts linuxHeartbeatIdentity).
ALTER TABLE "Endpoint" ADD COLUMN "linuxWorkerEnrolmentIdentity" INTEGER;
ALTER TABLE "Endpoint" ADD CONSTRAINT "Endpoint_linux_worker_enrolment_identity_check"
  CHECK ("linuxWorkerEnrolmentIdentity" IS NULL OR ("linuxWorkerEnrolmentIdentity" >= 0 AND "linuxWorkerEnrolmentIdentity" <= 99));
