import { CallHandler, ExecutionContext, ForbiddenException, Injectable, NestInterceptor } from '@nestjs/common';
import { Observable } from 'rxjs';
import { runAsMachine } from '../common/machine-context';
import { isMachine, type MachinePrincipal } from './machine-principal';

/**
 * Runs an API-key handler inside the request's machine context (0.161,
 * §152), so the checks that are handed no actor (assertFresh, the audit row)
 * see the key. On every API-key controller, after ApiKeyAuthGuard: a request
 * that reaches it without a machine principal is refused.
 */
@Injectable()
export class MachineContextInterceptor implements NestInterceptor {
  intercept(ctx: ExecutionContext, next: CallHandler): Observable<unknown> {
    const user = ctx.switchToHttp().getRequest().user as { machine?: MachinePrincipal } | undefined;
    if (!isMachine(user)) throw new ForbiddenException({ code: 'ROUTE_NOT_DECLARED', message: 'This route is for API keys only.' });
    const m = user!.machine!;
    return new Observable((sub) => runAsMachine(m, () => {
      const s = next.handle().subscribe(sub);
      return () => s.unsubscribe();
    }));
  }
}
