import { Body, Controller, Get, HttpCode, HttpStatus, Param, Post, Query, Res, UseGuards } from '@nestjs/common';
import type { Response } from 'express';
import { JwtAuthGuard } from '../common/guards/jwt-auth.guard';
import { CapabilitiesGuard } from '../common/guards/capabilities.guard';
import { RequireCapability } from '../common/decorators/require-capability.decorator';
import { Actor } from '../common/decorators/actor.decorator';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';
import { RateLimit } from '../common/throttling';
import type { ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { InventorySnapshotsService } from './inventory-snapshots.service';

/**
 * 0.285 (§292, dm.inventory-snapshots): Reports → Inventory counts.
 *
 *   GET  /inventory/snapshots?businessId=&from=&to=&cursor=&limit=  the business's snapshots, newest first
 *   GET  /inventory/snapshots/:id?cursor=&limit=                    one snapshot and a page of its members
 *   GET  /inventory/snapshots/:id/verify                            replay: re-hash and re-count the stored members
 *   GET  /inventory/snapshots/:id/members.csv                       every member (audited REPORT_EXPORTED)
 *   POST /inventory/snapshots {businessId}                          take one now (audited INVENTORY_SNAPSHOT_TAKEN)
 *
 * computers:view at the guard; the service then requires sight of the whole
 * business (InventorySnapshotsService.wholeCustomer). Another business's
 * snapshot is a 404. Nothing here changes a device or a computer row.
 */
@NoStepUp()
@NoSignedApproval()
@Controller('inventory/snapshots')
@UseGuards(JwtAuthGuard, CapabilitiesGuard)
export class InventorySnapshotsController {
  constructor(private readonly svc: InventorySnapshotsService) {}

  @ObjectScope('owner')
  @Get()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async list(@Actor() actor: ActorContext, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.list(actor, q, { businessId: q.businessId, from: q.from, to: q.to, cursor: q.cursor, limit: q.limit }) };
  }

  @ObjectScope('owner')
  @Post()
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  @HttpCode(HttpStatus.CREATED)
  async take(@Actor() actor: ActorContext, @Body() body: { businessId?: unknown }) {
    return { success: true, data: await this.svc.takeNow(actor, body?.businessId) };
  }

  @ObjectScope('owner')
  @Get(':id/verify')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(30)
  async verify(@Actor() actor: ActorContext, @Param('id') id: string) {
    return { success: true, data: await this.svc.verify(actor, id) };
  }

  @ObjectScope('owner')
  @Get(':id/members.csv')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  @RateLimit(10)
  async csv(@Actor() actor: ActorContext, @Param('id') id: string, @Res() res: Response) {
    const out = await this.svc.exportCsv(actor, id);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${out.filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Rows', String(out.rows));
    res.send(out.csv);
  }

  @ObjectScope('owner')
  @Get(':id')
  @RequireCapability(CAP.COMPUTERS_VIEW)
  async read(@Actor() actor: ActorContext, @Param('id') id: string, @Query() q: Record<string, unknown>) {
    return { success: true, data: await this.svc.read(actor, id, q, { cursor: q.cursor, limit: q.limit }) };
  }
}
