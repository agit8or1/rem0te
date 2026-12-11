-- 0.179 (perf.alert-delete-cost): an index on MonitorAlert."parentId".
--
-- "parentId" is a self-reference (a site outage's children) with ON DELETE
-- SET NULL, and nothing indexed it. Deleting an alert therefore makes
-- PostgreSQL find its children with a scan of the whole table, once per
-- deleted row: removing 50,001 alerts from a table of about 180,000 took
-- more than ten minutes on the scratch database. The retention sweep and a
-- customer's deletion delete alerts the same way. An index only; no row,
-- constraint or rule changes.
CREATE INDEX "MonitorAlert_parentId_idx" ON "MonitorAlert"("parentId");
