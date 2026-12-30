import type { PrismaService } from '../prisma/prisma.service';
import { INVENTORY_STALE_DAYS_DEFAULT, inventoryStaleMs, validStaleDays } from '../common/inventory-state';

/**
 * 0.279 (dm.inventory-state, §286): Settings → Monitoring & API → Inventory
 * state, read. The one stored value is PlatformSettings.inventoryStaleDays
 * (CHECK 1–3650 in migration 0226); a row that does not exist yet reads as
 * the default. Written only by EndpointsService.setInventorySettings
 * (Platform Admin, audited INVENTORY_STATE_SETTING_CHANGED).
 */
export async function readInventoryStaleDays(prisma: PrismaService): Promise<number> {
  const p = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { inventoryStaleDays: true } });
  return validStaleDays(p?.inventoryStaleDays) ? p!.inventoryStaleDays : INVENTORY_STALE_DAYS_DEFAULT;
}

/** The threshold in days and in milliseconds, as the list and the device page use it. */
export async function readInventoryStale(prisma: PrismaService): Promise<{ days: number; ms: number }> {
  const days = await readInventoryStaleDays(prisma);
  return { days, ms: inventoryStaleMs(days) };
}
