/**
 * 0.286 (§293, dm.device-class-suggest): what endpoints/device-class.ts
 * decides on, read from what the computer already reported: its platform,
 * its inventory (operating system caption, chassis, maker and model,
 * installed programs) and the newest automatic Services snapshot. Reads only;
 * writes nothing. The caller has already checked the reader's scope.
 */
import type { PrismaService } from '../prisma/prisma.service';
import { isVirtualHardware, offeredSuggestion, suggestDeviceClass, type ClassFacts, type ClassSuggestion } from '../endpoints/device-class';

const names = (v: unknown, key: string, max: number): string[] => (Array.isArray(v) ? v : [])
  .slice(0, max).map((x) => (x && typeof x === 'object' ? (x as Record<string, unknown>)[key] : null)).filter((x): x is string => typeof x === 'string');

export async function classFactsOf(prisma: PrismaService, endpointId: string): Promise<{ deviceClass: string; facts: ClassFacts; servicesAt: Date | null; inventoryAt: Date | null } | null> {
  const ep = await prisma.endpoint.findUnique({
    where: { id: endpointId },
    select: { deviceClass: true, platform: true, inventory: { select: { osCaption: true, chassisType: true, manufacturer: true, model: true, software: true, collectedAt: true } } },
  });
  if (!ep) return null;
  const svc = await prisma.diagnosticRun.findFirst({
    where: { endpointId, key: 'service_list', status: 'COMPLETED', completedAt: { not: null } },
    orderBy: { completedAt: 'desc' }, select: { result: true, completedAt: true },
  });
  const services = svc?.result && typeof svc.result === 'object' ? names((svc.result as Record<string, unknown>).services, 'name', 1000) : [];
  const i = ep.inventory;
  return {
    deviceClass: ep.deviceClass,
    facts: {
      platform: ep.platform, osCaption: i?.osCaption ?? null, chassisType: i?.chassisType ?? null, manufacturer: i?.manufacturer ?? null, model: i?.model ?? null,
      services, software: names(i?.software, 'name', 500),
    },
    servicesAt: svc?.completedAt ?? null,
    inventoryAt: i?.collectedAt ?? null,
  };
}

/** The suggestion an administrator is offered now (offeredSuggestion's rules), with the facts' ages. */
export async function classSuggestionFor(prisma: PrismaService, endpointId: string, protectedClasses: readonly string[]): Promise<{ current: string; suggestion: ClassSuggestion | null; virtual: boolean; inventoryAt: Date | null; servicesAt: Date | null } | null> {
  const f = await classFactsOf(prisma, endpointId);
  if (!f) return null;
  return { current: f.deviceClass, suggestion: offeredSuggestion(f.deviceClass, suggestDeviceClass(f.facts), protectedClasses), virtual: isVirtualHardware(f.facts), inventoryAt: f.inventoryAt, servicesAt: f.servicesAt };
}
