import { Catch, HttpException, type ArgumentsHost, type ExceptionFilter } from '@nestjs/common';
import type { Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import { ConnectError } from './vendor/agit8or-connect/src/index.ts';
import { ERROR_NEXT } from './connect-protocol';

/**
 * Errors (0.271, §274). Protocol routes answer the v1 error body
 * (PROTOCOL.md §13); the token endpoint answers in OAuth form. Console routes
 * answer `{code, message, next}` (QUICK_CONNECT_UI.md §6.1). A message is the
 * SDK's or ours: neither ever carries a token, assertion, proof, code,
 * signature or key. Anything that is not a ConnectError is reported as
 * `server_error` with no detail.
 */
const safeMessage = (e: ConnectError) => (e.message.startsWith(`${e.code}: `) ? e.message.slice(e.code.length + 2) : e.message === e.code ? '' : e.message).slice(0, 200);

export function protocolError(e: unknown): HttpException {
  if (e instanceof HttpException) return e;
  const ce = e instanceof ConnectError ? e : new ConnectError('server_error', 'the request could not be completed', 500);
  const status = ce.status >= 400 && ce.status <= 599 ? ce.status : 400;
  return new HttpException({ error: { code: ce.code, message: safeMessage(ce), correlation_id: randomUUID() } }, status);
}

export function oauthError(e: unknown): HttpException {
  if (e instanceof HttpException) return e;
  const ce = e instanceof ConnectError ? e : new ConnectError('server_error', 'the request could not be completed', 500);
  const map: Record<string, string> = { invalid_token: 'invalid_client', invalid_signature: 'invalid_client', expired: 'invalid_client', invalid_dpop_proof: 'invalid_request' };
  const code = map[ce.code] ?? ce.code;
  const status = code === 'invalid_client' || code === 'replayed' ? 401 : ce.status >= 400 && ce.status <= 599 ? ce.status : 400;
  return new HttpException({ error: code, error_description: safeMessage(ce) }, status);
}

/** A console error: the code, a message that says what to do next, and the next action. */
export function adminError(e: unknown): HttpException {
  if (e instanceof HttpException) return e;
  const ce = e instanceof ConnectError ? e : new ConnectError('server_error', 'the request could not be completed', 500);
  const known = ERROR_NEXT[ce.code];
  const status = ce.status === 500 || ce.status === 503 ? ce.status : ce.status === 404 ? 404 : ce.status === 409 ? 409 : 400;
  return new HttpException({ code: ce.code, message: known?.message ?? (safeMessage(ce) || 'The request could not be completed.'), next: known?.next ?? null }, status);
}

export const cerr = (code: string, message = '', status = 400) => new ConnectError(code, message, status);

/**
 * The protocol routes' own exception filter: their errors go out exactly as
 * PROTOCOL.md §13 writes them (the v1 body, or OAuth form at the token
 * endpoint), not reshaped by the console's global filter. Anything that is
 * not already a protocol body (a throttler's 429, a guard's refusal, an
 * unexpected error) is answered in the v1 body with no detail.
 */
@Catch()
export class ConnectProtocolFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost) {
    const res = host.switchToHttp().getResponse<Response>();
    const req = host.switchToHttp().getRequest<Request>();
    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const body = exception.getResponse();
      if (body && typeof body === 'object' && 'error' in body) {
        if (status === 401 && !req.path.endsWith('/v1/token')) {
          const code = (body as { error?: { code?: string } }).error?.code ?? 'invalid_token';
          res.setHeader('WWW-Authenticate', `DPoP error="${/^[a-z_]{1,64}$/.test(code) ? code : 'invalid_token'}", algs="EdDSA"`);
        }
        res.status(status).json(body);
        return;
      }
      const code = status === 429 ? 'rate_limited' : status === 404 ? 'not_found' : status === 413 ? 'too_large' : status >= 500 ? 'server_error' : 'invalid_request';
      if (status === 429) res.setHeader('Retry-After', '60');
      res.status(status).json({ error: { code, message: '', correlation_id: randomUUID() } });
      return;
    }
    res.status(500).json({ error: { code: 'server_error', message: '', correlation_id: randomUUID() } });
  }
}
