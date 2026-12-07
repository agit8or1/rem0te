import { CanActivate, ExecutionContext, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import type { JwtPayload } from '../../auth/strategies/jwt.strategy';
import { buildActorContext, type ActorContext } from '../../rbac/access-control.service';
import { isOwnerRole } from '../../rbac/capabilities';

export const CUSTOMER_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * Who may set a customer's report branding (0.135, sec.reports-customer-branding,
 * §127): a Platform Admin, or a Business Owner of that customer in their own
 * right (their own membership, acting in it). A technician never does,
 * whatever the assignment carries: branding is the customer's own face on
 * its own report, not a computer task. A Business User never does.
 */
export function mayBrandCustomer(a: ActorContext, customerId: string): boolean {
  if (a.isPlatformAdmin) return true;
  if (a.technician) return false;
  if (!isOwnerRole(a.roleType)) return false;
  return a.businessId === customerId && (a.ownBusinessId ?? a.businessId) === customerId;
}

/**
 * The same rule as a guard, so a refused upload is refused before multer
 * reads a byte (guards run before interceptors; 0.131's PlatformAdminGuard
 * for the same reason). A malformed customer id is a 404.
 */
@Injectable()
export class CustomerReportBrandingGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest();
    const user = req.user as JwtPayload | undefined;
    const customerId = String(req.params?.customerId ?? '');
    if (!CUSTOMER_ID_RE.test(customerId)) throw new NotFoundException('Customer not found');
    if (!user || !mayBrandCustomer(buildActorContext(user), customerId)) {
      throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'A customer\'s report branding is set by a Business Owner of that customer, or by a Platform Admin.' });
    }
    return true;
  }
}
