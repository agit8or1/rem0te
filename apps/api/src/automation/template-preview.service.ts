import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { z } from 'zod';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActionsService } from '../actions/actions.service';
import { catalogEntry, MAX_TARGETS } from '../actions/catalog';
import { GroupMembershipService } from '../group-policy/membership.service';

const Id = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);

/**
 * 0.172 (§162): the body of POST /templates/preview. One catalog action
 * (a maintenance action, a script run or a software install or removal: the
 * approved templates are all catalog actions), and either the computers it
 * would name or one device group of one customer. Parameters are optional:
 * without them nothing is said about whether they are allowed.
 */
export const TemplatePreviewDto = z.object({
  actionId: z.string().max(80),
  version: z.number().int().positive(),
  endpointIds: z.array(Id).min(1).max(MAX_TARGETS * 8).optional(),
  groupId: Id.optional(),
  businessId: Id.optional(),
  params: z.record(z.string(), z.unknown()).optional(),
}).strict().refine((b) => !!b.endpointIds !== !!b.groupId, { message: 'name endpointIds or groupId, not both' })
  .refine((b) => !b.groupId || !!b.businessId, { message: 'a group needs its businessId' });

/**
 * A template, previewed (0.172, §162). The computers are resolved now,
 * through the functions the request path uses: a device group is expanded by
 * GroupMembershipService, as the automation sweep expands one before it
 * calls createPlan, and every computer then goes through createPlan's own
 * admitTarget and assertTargetReady (ActionsService.previewPlan) as the reader.
 * Nothing here creates a plan, asks the signer to sign, or writes a row.
 */
@Injectable()
export class TemplatePreviewService {
  constructor(
    private readonly acl: AccessControlService,
    private readonly actions: ActionsService,
    private readonly membership: GroupMembershipService,
  ) {}

  async preview(actor: ActorContext, raw: unknown) {
    const p = TemplatePreviewDto.safeParse(raw);
    if (!p.success) throw new BadRequestException({ code: 'INVALID_REQUEST', message: p.error.issues.slice(0, 3).map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });
    const dto = p.data;
    const action = catalogEntry(dto.actionId, dto.version);
    if (!action) throw new BadRequestException({ code: 'ACTION_NOT_IN_CATALOG', message: 'Only catalog actions can be previewed: there is nothing else to request.' });
    let ids: string[];
    let group: { id: string; name: string; kind: 'static' | 'rule' } | null = null;
    if (dto.groupId) {
      await this.acl.assertBusinessInScope(actor, dto.businessId!);
      const g = await this.membership.groupForPolicy(dto.businessId!, dto.groupId).catch((e) => {
        if (e instanceof NotFoundException) throw new NotFoundException('Group not found');
        throw e;
      });
      ids = (await this.membership.snapshot([g.id])).members(g.id);
      group = { id: g.id, name: g.name, kind: g.kind };
    } else ids = dto.endpointIds!;
    const out = await this.actions.previewPlan(actor, action, ids, dto.params ?? null);
    return { ...out, group };
  }
}
