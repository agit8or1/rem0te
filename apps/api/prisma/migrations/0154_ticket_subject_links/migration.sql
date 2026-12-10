-- 0.173 (§163, cs.ticket-subject-links): a ticket this computer already has,
-- linked to a security finding on it or to its connectivity state, with
-- stable ids and the time that state was observed. Rules in words:
-- apps/api/src/psa/subject-links.ts and docs/integration-clientst0r.md.
--
-- Ids, closed values and times only. No evidence, basis, fingerprint, title,
-- name, host name, ticket subject, body, reference or address is stored: the
-- reference and address are read from the ticket's own row when shown.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'TICKET_SUBJECT_LINKED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'TICKET_SUBJECT_UNLINKED';

CREATE TABLE "TicketSubjectLink" (
  "id"                   TEXT NOT NULL,
  "tenantId"             TEXT,
  "customerId"           TEXT,
  "endpointId"           TEXT NOT NULL,
  "ticketSource"         TEXT NOT NULL,
  "psaTicketId"          TEXT,
  "integrationRequestId" TEXT,
  "subjectKind"          TEXT NOT NULL,
  "controlId"            TEXT,
  "observedStatus"       TEXT NOT NULL,
  "observedAt"           TIMESTAMP(3),
  "linkedById"           TEXT NOT NULL,
  "linkedAt"             TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "unlinkedById"         TEXT,
  "unlinkedAt"           TIMESTAMP(3),
  CONSTRAINT "TicketSubjectLink_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "TicketSubjectLink_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "TicketSubjectLink_psaTicketId_fkey" FOREIGN KEY ("psaTicketId") REFERENCES "PsaTicket"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "TicketSubjectLink_integrationRequestId_fkey" FOREIGN KEY ("integrationRequestId") REFERENCES "IntegrationRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  -- subject-links.ts TICKET_SOURCES, and exactly the one ticket its source names.
  CONSTRAINT "TicketSubjectLink_ticket" CHECK (
    ("ticketSource" = 'psa' AND "psaTicketId" IS NOT NULL AND "integrationRequestId" IS NULL)
    OR ("ticketSource" = 'clientst0r' AND "integrationRequestId" IS NOT NULL AND "psaTicketId" IS NULL)
  ),
  -- subject-links.ts SUBJECT_KINDS, FINDING_STATES and DEVICE_STATES, in order.
  -- A finding names its control (CONTROL_ID_RE) and when it was checked.
  CONSTRAINT "TicketSubjectLink_subject" CHECK (
    ("subjectKind" = 'finding' AND "controlId" IS NOT NULL
      AND "controlId" ~ '^[a-z0-9][a-z0-9_.]{0,79}$'
      AND "observedStatus" IN ('pass', 'fail', 'unknown', 'not_applicable')
      AND "observedAt" IS NOT NULL)
    OR ("subjectKind" = 'device' AND "controlId" IS NULL
      AND "observedStatus" IN ('online', 'agent_silent', 'offline'))
  ),
  -- Ending is all or nothing.
  CONSTRAINT "TicketSubjectLink_unlinked" CHECK (("unlinkedAt" IS NULL) = ("unlinkedById" IS NULL))
);

CREATE INDEX "TicketSubjectLink_endpointId_linkedAt_idx" ON "TicketSubjectLink"("endpointId", "linkedAt");
-- One open link per ticket and subject.
CREATE UNIQUE INDEX "TicketSubjectLink_open_key" ON "TicketSubjectLink" (
  "endpointId", "subjectKind", COALESCE("controlId", ''), COALESCE("psaTicketId", ''), COALESCE("integrationRequestId", '')
) WHERE "unlinkedAt" IS NULL;

-- The ticket is this computer's, and the row is in the computer's business
-- and tenant. Anything else is refused, whoever writes it.
CREATE FUNCTION ticket_subject_link_same_computer() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE ep RECORD; owner TEXT;
BEGIN
  SELECT "customerId", "tenantId" INTO ep FROM "Endpoint" WHERE id = NEW."endpointId";
  IF NEW."customerId" IS DISTINCT FROM ep."customerId" OR NEW."tenantId" IS DISTINCT FROM ep."tenantId" THEN
    RAISE EXCEPTION 'TicketSubjectLink must be in its computer''s business and tenant';
  END IF;
  IF NEW."psaTicketId" IS NOT NULL THEN
    SELECT "endpointId" INTO owner FROM "PsaTicket" WHERE id = NEW."psaTicketId";
  ELSE
    SELECT "endpointId" INTO owner FROM "IntegrationRequest" WHERE id = NEW."integrationRequestId";
  END IF;
  IF owner IS DISTINCT FROM NEW."endpointId" THEN
    RAISE EXCEPTION 'TicketSubjectLink ticket belongs to another computer';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ticket_subject_link_same_computer BEFORE INSERT ON "TicketSubjectLink"
  FOR EACH ROW EXECUTE FUNCTION ticket_subject_link_same_computer();

-- A link is never edited: the one change is ending an open one, once.
CREATE FUNCTION ticket_subject_link_end_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."unlinkedAt" IS NOT NULL
     OR NEW."unlinkedAt" IS NULL
     OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId"
     OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
     OR NEW."endpointId" IS DISTINCT FROM OLD."endpointId"
     OR NEW."ticketSource" IS DISTINCT FROM OLD."ticketSource"
     OR NEW."psaTicketId" IS DISTINCT FROM OLD."psaTicketId"
     OR NEW."integrationRequestId" IS DISTINCT FROM OLD."integrationRequestId"
     OR NEW."subjectKind" IS DISTINCT FROM OLD."subjectKind"
     OR NEW."controlId" IS DISTINCT FROM OLD."controlId"
     OR NEW."observedStatus" IS DISTINCT FROM OLD."observedStatus"
     OR NEW."observedAt" IS DISTINCT FROM OLD."observedAt"
     OR NEW."linkedById" IS DISTINCT FROM OLD."linkedById"
     OR NEW."linkedAt" IS DISTINCT FROM OLD."linkedAt" THEN
    RAISE EXCEPTION 'TicketSubjectLink is only ever ended, once';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ticket_subject_link_end_only BEFORE UPDATE ON "TicketSubjectLink"
  FOR EACH ROW EXECUTE FUNCTION ticket_subject_link_end_only();

-- A computer that moves to another business or tenant takes none of its old
-- business's ticket links with it.
CREATE FUNCTION ticket_subject_link_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "TicketSubjectLink" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER endpoint_ticket_subject_link_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION ticket_subject_link_forget_on_move();
