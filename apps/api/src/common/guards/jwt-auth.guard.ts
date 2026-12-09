import { Injectable, ExecutionContext, UnauthorizedException } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '../decorators/public.decorator';
import { bearerFrom } from '../../apikeys/bearer';

@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {
  constructor(private readonly reflector: Reflector) {
    super();
  }

  canActivate(context: ExecutionContext) {
    const isPublic = this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (isPublic) return true;
    // 0.161 (§152): every session-only route refuses an API key by name. A
    // key is never a session; it is accepted only where ApiKeyAuthGuard is.
    const auth = context.switchToHttp().getRequest()?.headers?.authorization;
    if (bearerFrom(auth)) {
      throw new UnauthorizedException({ code: 'API_KEY_NOT_ACCEPTED', message: 'An API key is accepted only under /api/v1/pub/v1. This route needs a signed-in person.' });
    }
    return super.canActivate(context);
  }
}
