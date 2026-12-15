-- A computer's enrolment identity, separate from its authenticator (0.215,
-- §210, sec.agent-secret-rotation-approvals).
--
-- Both columns start empty: a null enrolmentSecretSha256 means the identity
-- is agentSecretHash, exactly as every approval named it before this release.
-- Only EnrollmentService.confirmSecretRotation sets it, when the signed agent
-- says it keeps the same identity (enrolmentIdentityProtocol, and the confirm
-- asking for it); every other binding of a secret clears it.

ALTER TABLE "RustdeskNode"
  ADD COLUMN "enrolmentSecretSha256" TEXT,
  ADD COLUMN "enrolmentIdentityProtocol" INTEGER;

-- A digest, never with no secret bound, and never the bound secret's own
-- digest (it is the digest of a secret rotated away).
ALTER TABLE "RustdeskNode"
  ADD CONSTRAINT "RustdeskNode_enrolment_digest" CHECK ("enrolmentSecretSha256" IS NULL OR "enrolmentSecretSha256" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "RustdeskNode_enrolment_needs_secret" CHECK ("enrolmentSecretSha256" IS NULL OR ("agentSecretHash" IS NOT NULL AND "enrolmentSecretSha256" <> "agentSecretHash"));
