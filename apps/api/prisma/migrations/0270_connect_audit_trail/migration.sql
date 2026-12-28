-- 0.307 (connect.audit-checkpoints): the Agit8or Connect audit trail in the
-- protocol's form (the vendored kit's connect_audit and
-- connect_audit_checkpoint, plus the ActivityLog seq each entry came from).
-- Append-only: rows are only ever inserted, by connect-audit-trail.ts.
CREATE TABLE "connect_audit" (
    "seq" BIGINT NOT NULL,
    "record" TEXT NOT NULL,
    "prev_hash" TEXT NOT NULL,
    "hash" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    "source_seq" BIGINT NOT NULL,
    CONSTRAINT "connect_audit_pkey" PRIMARY KEY ("seq"),
    CONSTRAINT "connect_audit_seq_positive" CHECK ("seq" >= 1),
    CONSTRAINT "connect_audit_hashes" CHECK ("hash" ~ '^[0-9a-f]{64}$' AND "prev_hash" ~ '^[0-9a-f]{64}$')
);
CREATE UNIQUE INDEX "connect_audit_source_seq_key" ON "connect_audit"("source_seq");

CREATE TABLE "connect_audit_checkpoint" (
    "seq" BIGINT NOT NULL,
    "hash" TEXT NOT NULL,
    "jws" TEXT NOT NULL,
    "created_at" BIGINT NOT NULL,
    CONSTRAINT "connect_audit_checkpoint_pkey" PRIMARY KEY ("seq")
);

CREATE FUNCTION connect_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'the Connect audit trail is append-only (%)', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER connect_audit_append_only BEFORE UPDATE OR DELETE ON "connect_audit" FOR EACH ROW EXECUTE FUNCTION connect_audit_append_only();
CREATE TRIGGER connect_audit_checkpoint_append_only BEFORE UPDATE OR DELETE ON "connect_audit_checkpoint" FOR EACH ROW EXECUTE FUNCTION connect_audit_append_only();
