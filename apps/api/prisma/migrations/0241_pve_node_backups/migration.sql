-- 0.300 (pm.pve-backup-other-node-local): each node's own backup evidence,
-- from its latest signed rem0te-pve-discovery/1 (the statement's `backups`
-- field, as verified). The cluster's evidence is the merge of every node's
-- recent one, so a backup on another node's local storage is seen.
-- Nullable, no default: a node discovered before 0.300, or by a worker
-- before 0.276, has none until it is discovered again.
ALTER TABLE "PveNode" ADD COLUMN "backups" JSONB;
