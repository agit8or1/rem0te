-- 0.303 (connect.sync-queue-rewrap, §275): the owner's decision of
-- 2026-12-27. A queued event's body may be re-sealed under the current
-- CONNECT_MASTER_KEY, and nothing else about the row may change in that
-- UPDATE. The trigger allows a body change only when all of these hold:
--   - the transaction declared the re-seal and its target key
--     (set_config('rem0te.connect_queue_reseal', <key id>, true));
--   - the new body is a five-part a8cq1 envelope under that key, and the old
--     one was under another key;
--   - the row is pending and every other column is as it was.
-- That the plaintext is byte for byte the same (and its SHA-256) is checked by
-- the one caller before it writes (connect-sync-policy.ts reseal); the
-- database cannot open a body. Every other rule of 0219 is unchanged.
-- No row is touched here.
CREATE OR REPLACE FUNCTION connect_event_queue_owner() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE target TEXT;
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT "tenantId" INTO NEW.owner_tenant FROM "ConnectConnection" WHERE "id" = NEW.connection_id;
    IF NOT FOUND OR NEW.owner_tenant IS NULL THEN
      RAISE EXCEPTION 'connect_event_queue row for an unknown connection' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.event_id <> OLD.event_id OR NEW.connection_id <> OLD.connection_id OR NEW.owner_tenant <> OLD.owner_tenant
     OR NEW.tenant <> OLD.tenant OR NEW.event_type <> OLD.event_type OR NEW.seq <> OLD.seq THEN
    RAISE EXCEPTION 'a queued event keeps its id, connection, owner, tenant, type and body' USING ERRCODE = '23514';
  END IF;
  IF NEW.body <> OLD.body THEN
    target := current_setting('rem0te.connect_queue_reseal', true);
    IF target IS NULL OR target = '' OR OLD.status <> 'pending'
       OR array_length(string_to_array(NEW.body, '.'), 1) <> 5 OR split_part(NEW.body, '.', 1) <> 'a8cq1'
       OR split_part(NEW.body, '.', 2) <> target OR split_part(OLD.body, '.', 2) = target
       OR NEW.created_at <> OLD.created_at OR NEW.status <> OLD.status OR NEW.attempts <> OLD.attempts
       OR NEW.reached_attempts <> OLD.reached_attempts OR NEW.next_attempt_at <> OLD.next_attempt_at
       OR NEW.lease_owner IS DISTINCT FROM OLD.lease_owner OR NEW.lease_until IS DISTINCT FROM OLD.lease_until
       OR NEW.last_error IS DISTINCT FROM OLD.last_error OR NEW.delivered_at IS DISTINCT FROM OLD.delivered_at
       OR NEW.requeued_from IS DISTINCT FROM OLD.requeued_from THEN
      RAISE EXCEPTION 'a queued event keeps its id, connection, owner, tenant, type and body' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
