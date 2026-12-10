import { SetMetadata } from '@nestjs/common';
import { AUTHORIZED_IN_HANDLER_KEY, type InHandlerKind } from '../route-access';

/**
 * This route's authorization is its handler's or its service's own check
 * (0.176, §166). It counts only for a route on the reviewed list,
 * `IN_HANDLER_ROUTES` in common/route-access.ts, under the same kind; on any
 * other route PermissionsGuard refuses it as undeclared. On a class it marks
 * every route of the class that declares nothing else.
 */
export const AuthorizedInHandler = (kind: InHandlerKind) => SetMetadata(AUTHORIZED_IN_HANDLER_KEY, kind);
