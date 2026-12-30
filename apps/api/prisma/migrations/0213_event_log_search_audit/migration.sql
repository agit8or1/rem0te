-- 0.265 (§268, mon.event-log-search): every central event-log search is
-- recorded, as its export already is, with ids, closed filters and counts
-- only (free text, provider and tag only as present or not). Additive: one
-- audit action. No table, no backfill, no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'EVENT_LOG_SEARCHED';
