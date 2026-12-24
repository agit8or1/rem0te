-- 0.278 (§285, ra.technician-collaboration): who is on a device right now,
-- and handoff notes on a device or an alert. Additive: four tables and two
-- audit actions. No backfill, no UPDATE, no DELETE of existing rows.
--
-- A handoff note is append-only. The note row and every revision are never
-- updated (a trigger refuses it, but for nulling the author when the account
-- is deleted, which ON DELETE SET NULL does), an edit is a new revision, and
-- neither is deleted except by a cascade from its device, alert, customer or
-- thread root (the trigger refuses a DELETE made directly, at trigger depth
-- 1). The text is plain, 1 to 4,000 characters, with no control character
-- but a line feed or a tab (CHECK); the service also redacts what looks
-- like a credential before it is stored.

ALTER TYPE "ActivityAction" ADD VALUE 'HANDOFF_NOTE_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE 'HANDOFF_NOTE_EDITED';

-- CreateTable
CREATE TABLE "DevicePresence" (
    "userId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT,
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DevicePresence_pkey" PRIMARY KEY ("userId","endpointId")
);

-- CreateTable
CREATE TABLE "HandoffNote" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT,
    "endpointId" TEXT,
    "alertId" TEXT,
    "parentId" TEXT,
    "authorId" TEXT,
    "kind" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "HandoffNote_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "HandoffNoteRevision" (
    "id" TEXT NOT NULL,
    "noteId" TEXT NOT NULL,
    "revision" INTEGER NOT NULL,
    "body" TEXT NOT NULL,
    "authorId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "HandoffNoteRevision_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "HandoffMention" (
    "id" TEXT NOT NULL,
    "noteId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "emailStatus" TEXT NOT NULL DEFAULT 'pending',
    "notifiedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "HandoffMention_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "DevicePresence_endpointId_lastSeenAt_idx" ON "DevicePresence"("endpointId", "lastSeenAt");

-- CreateIndex
CREATE INDEX "DevicePresence_lastSeenAt_idx" ON "DevicePresence"("lastSeenAt");

-- CreateIndex
CREATE INDEX "HandoffNote_endpointId_createdAt_idx" ON "HandoffNote"("endpointId", "createdAt");

-- CreateIndex
CREATE INDEX "HandoffNote_alertId_createdAt_idx" ON "HandoffNote"("alertId", "createdAt");

-- CreateIndex
CREATE INDEX "HandoffNote_parentId_idx" ON "HandoffNote"("parentId");

-- CreateIndex
CREATE UNIQUE INDEX "HandoffNoteRevision_noteId_revision_key" ON "HandoffNoteRevision"("noteId", "revision");

-- CreateIndex
CREATE INDEX "HandoffMention_userId_createdAt_idx" ON "HandoffMention"("userId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "HandoffMention_noteId_userId_key" ON "HandoffMention"("noteId", "userId");

-- AddForeignKey
ALTER TABLE "DevicePresence" ADD CONSTRAINT "DevicePresence_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DevicePresence" ADD CONSTRAINT "DevicePresence_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DevicePresence" ADD CONSTRAINT "DevicePresence_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "MonitorAlert"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_parentId_fkey" FOREIGN KEY ("parentId") REFERENCES "HandoffNote"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_authorId_fkey" FOREIGN KEY ("authorId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNoteRevision" ADD CONSTRAINT "HandoffNoteRevision_noteId_fkey" FOREIGN KEY ("noteId") REFERENCES "HandoffNote"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffNoteRevision" ADD CONSTRAINT "HandoffNoteRevision_authorId_fkey" FOREIGN KEY ("authorId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffMention" ADD CONSTRAINT "HandoffMention_noteId_fkey" FOREIGN KEY ("noteId") REFERENCES "HandoffNote"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "HandoffMention" ADD CONSTRAINT "HandoffMention_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Exactly one subject: a device or an alert.
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_one_subject" CHECK (("endpointId" IS NULL) <> ("alertId" IS NULL));
ALTER TABLE "HandoffNote" ADD CONSTRAINT "HandoffNote_kind_check" CHECK ("kind" IN ('note', 'handoff'));
ALTER TABLE "HandoffNoteRevision" ADD CONSTRAINT "HandoffNoteRevision_revision_check" CHECK ("revision" BETWEEN 1 AND 20);
ALTER TABLE "HandoffNoteRevision" ADD CONSTRAINT "HandoffNoteRevision_body_check" CHECK (char_length("body") BETWEEN 1 AND 4000 AND "body" !~ E'[\\x01-\\x08\\x0B-\\x1F\\x7F]');
ALTER TABLE "HandoffMention" ADD CONSTRAINT "HandoffMention_status_check" CHECK (char_length("emailStatus") BETWEEN 1 AND 40);

-- Append-only: no UPDATE but nulling the author, no DELETE but by a cascade.
CREATE FUNCTION "handoff_append_only"() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF pg_trigger_depth() <= 1 THEN
      RAISE EXCEPTION 'HANDOFF_APPEND_ONLY: % rows are deleted only with their device, alert or customer', TG_TABLE_NAME USING ERRCODE = 'P0001';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW."authorId" IS NULL AND (to_jsonb(NEW) - 'authorId') = (to_jsonb(OLD) - 'authorId') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'HANDOFF_APPEND_ONLY: % rows are never updated; an edit is a new revision', TG_TABLE_NAME USING ERRCODE = 'P0001';
END;
$$;
CREATE TRIGGER "HandoffNote_append_only" BEFORE UPDATE OR DELETE ON "HandoffNote" FOR EACH ROW EXECUTE FUNCTION "handoff_append_only"();
CREATE TRIGGER "HandoffNoteRevision_append_only" BEFORE UPDATE OR DELETE ON "HandoffNoteRevision" FOR EACH ROW EXECUTE FUNCTION "handoff_append_only"();
