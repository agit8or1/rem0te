import './common/bigint-json';
import { NestFactory } from '@nestjs/core';
import { PublicUrlService } from './platform/public-url.service';
import { RequestMethod, ValidationPipe } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { NestExpressApplication } from '@nestjs/platform-express';
import * as cookieParser from 'cookie-parser';
import helmet from 'helmet';
import * as fs from 'fs';
import * as path from 'path';
import { AppModule } from './app.module';
import { SafeConsoleLogger } from './common/safe-logger';


function readVersion(): { version: string; commit: string; buildDate: string } {
  let version = '0.0.0';
  try {
    const versionFile = process.env.VERSION_FILE ?? path.join(__dirname, '..', '..', '..', '..', 'version.json');
    if (fs.existsSync(versionFile)) {
      version = (JSON.parse(fs.readFileSync(versionFile, 'utf8')) as { version?: string }).version ?? version;
    }
  } catch { /* ignore */ }
  const commit = process.env.BUILD_COMMIT ?? 'unknown';
  const buildDate = process.env.BUILD_DATE ?? 'unknown';
  return { version, commit, buildDate };
}

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, {
    // 0.325.4 (§351): one log entry is one line, whatever a message carries.
    logger: new SafeConsoleLogger({ logLevels: ['error', 'warn', 'log'] }),
    // The integration routes verify an Ed25519 signature over the exact bytes
    // received, so the raw body must survive JSON parsing (req.rawBody).
    rawBody: true,
  });

  // Endpoints POST collected event-log pages here, and the default Express
  // limit is 100 KB — a page of 200 events is several times that and comes
  // back as a 413 the agent has no way to report. The cap is deliberate
  // rather than generous: EndpointInventoryService clamps a result to 200
  // events of 2000 characters, which fits inside this with room to spare, and
  // /enrollment/command-result is rate limited because it is a public route.
  app.useBodyParser('json', { limit: '1mb' });
  // 0.262 (§265): a session recording segment is its raw bytes, only under
  // this content type (POST /tray/recordings/segment, at most 4 MiB; the
  // service refuses a larger one by its own rule rather than the parser's).
  app.useBodyParser('raw', { type: 'application/x-rem0te-recording-segment', limit: '5mb' });

  const config = app.get(ConfigService);
  const port = config.get<number>('PORT') ?? config.get<number>('API_PORT') ?? 3001;
  const nodeEnv = config.get<string>('NODE_ENV') ?? 'development';

  // Trusted-proxy configuration for req.ip resolution.
  //
  //   TRUSTED_PROXIES=loopback,linklocal,uniquelocal        # named ranges
  //   TRUSTED_PROXIES=10.0.0.0/8,127.0.0.1                  # explicit CIDRs
  //   TRUSTED_PROXIES=1                                     # trust the first hop only
  //   TRUSTED_PROXIES=false                                 # disable X-Forwarded-* trust
  //
  // Default: trust only loopback, matching a same-host Caddy/nginx reverse proxy.
  // NEVER default to `true` — that lets any client spoof X-Forwarded-For and bypass
  // GeoIP / rate-limiting / audit source-IP checks.
  const trustedProxies = process.env.TRUSTED_PROXIES ?? 'loopback';
  if (trustedProxies === 'false' || trustedProxies === '0') {
    app.set('trust proxy', false);
  } else if (/^\d+$/.test(trustedProxies)) {
    app.set('trust proxy', parseInt(trustedProxies, 10));
  } else if (trustedProxies.includes(',') || trustedProxies.includes('/')) {
    app.set('trust proxy', trustedProxies.split(',').map((s) => s.trim()).filter(Boolean));
  } else {
    app.set('trust proxy', trustedProxies);
  }

  // Security headers
  app.use(
    helmet({
      contentSecurityPolicy: nodeEnv === 'production',
      crossOriginEmbedderPolicy: false,
    }),
  );

  // Maintenance mode. Set MAINTENANCE_MODE=true in the environment to block
  // every non-admin, non-health, non-launcher endpoint with a 503 + a small
  // JSON body clients can render as a banner. Admin auth + rescue routes are
  // still available so platform operators can turn it back off.
  app.use((req: import('express').Request, res: import('express').Response, next: import('express').NextFunction) => {
    if (process.env.MAINTENANCE_MODE !== 'true') return next();
    // Allow the operator to log in + read version so they can turn it off.
    const path = req.path;
    const allowlist = [
      '/api/v1/auth/login',
      '/api/v1/auth/logout',
      '/api/v1/auth/me',
      '/api/v1/auth/mfa/verify',
      '/api/v1/admin/update/version',
      '/api/v1/public/rustdesk-config',
      '/api/v1/enrollment/heartbeat',
      '/api/v1/enrollment/confirm-rotation',
      '/api/v1/enrollment/rotate-secret', // 0.201.0 (§198): and /confirm, by the prefix rule below
      '/api/v1/healthz', // v0.28: the external monitor must still see the portal in maintenance
    ];
    if (allowlist.some((p) => path === p || path.startsWith(p + '/'))) return next();
    res.status(503).json({
      success: false,
      code: 'MAINTENANCE',
      message: 'Rem0te is in maintenance mode. Try again shortly.',
    });
  });

  // Cookie parser (for access_token cookie)
  app.use(cookieParser());

  // CORS — allow frontend origin with credentials
  // The allowed origin follows the public address setting (Settings → General),
  // so it is resolved per request rather than fixed at boot.
  const publicUrls = app.get(PublicUrlService);
  app.enableCors({
    origin: (origin: string | undefined, cb: (err: Error | null, allow?: boolean | string) => void) => {
      if (!origin) return cb(null, false);
      cb(null, publicUrls.corsOrigins().includes(origin) ? origin : false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  });

  // Global validation pipe
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
      transformOptions: { enableImplicitConversion: true },
    }),
  );

  // Global prefix. The ticket-rmm-v1 integration lives at /api/integration/v1
  // (its own versioned contract, docs/contracts/ticket-rmm-v1) and is excluded.
  app.setGlobalPrefix('api/v1', {
    exclude: [
      { path: 'api/integration/v1/capabilities', method: RequestMethod.GET },
      { path: 'api/integration/v1/jobs', method: RequestMethod.POST },
      { path: 'api/integration/v1/jobs/:job_id', method: RequestMethod.GET },
      { path: 'api/integration/v1/jobs/:job_id/events', method: RequestMethod.GET },
      { path: 'api/integration/v1/action-proposals', method: RequestMethod.POST },
      { path: 'api/integration/v1/action-proposals/:job_id', method: RequestMethod.GET },
      // 0.295 (§302, PROPOSED P28): a proposal's signed status events (a 404 unless proposal_events_v1 is offered).
      { path: 'api/integration/v1/action-proposals/:job_id/events', method: RequestMethod.GET },
      { path: 'api/integration/v1/alerts/events', method: RequestMethod.GET },
      { path: 'api/integration/v1/alerts/:alert_id', method: RequestMethod.GET },
      { path: 'api/integration/v1/alerts/:alert_id/ticket', method: RequestMethod.POST },
      // Revision 3 (0.158): diagnostics, fixes, remote launch, handoffs, the computer summary.
      { path: 'api/integration/v1/diagnostics/requests', method: RequestMethod.POST },
      { path: 'api/integration/v1/diagnostics/requests/:request_id', method: RequestMethod.GET },
      { path: 'api/integration/v1/diagnostics/requests/:request_id/events', method: RequestMethod.GET },
      { path: 'api/integration/v1/fixes', method: RequestMethod.POST },
      { path: 'api/integration/v1/fixes/:request_id', method: RequestMethod.GET },
      { path: 'api/integration/v1/fixes/:request_id/events', method: RequestMethod.GET },
      { path: 'api/integration/v1/remote/launch', method: RequestMethod.POST },
      { path: 'api/integration/v1/handoffs', method: RequestMethod.POST },
      { path: 'api/integration/v1/computers/:endpoint_id/summary', method: RequestMethod.GET },
      // 0.289 (§296): PROPOSED P24's inventory reads, behind P19 (404 unless both switches are on).
      { path: 'api/integration/v1/inventory/snapshots', method: RequestMethod.GET },
      { path: 'api/integration/v1/inventory/snapshots/:snapshot_id', method: RequestMethod.GET },
      { path: 'api/integration/v1/inventory/events', method: RequestMethod.GET },
      // 0.296 (§303): PROPOSED P32's reads, behind P19 (404 unless both switches are on).
      { path: 'api/integration/v1/organizations/:organization_id/period-summary', method: RequestMethod.GET },
      { path: 'api/integration/v1/computers/:endpoint_id/changes', method: RequestMethod.GET },
    ],
  });

  const httpServer = await app.listen(port, '127.0.0.1');
  // Node's default keepAliveTimeout is 5s — shorter than Caddy's connection pool.
  // Race condition: Caddy reuses a connection that Node just closed → 502.
  // Fix: set to 65s so Node outlasts the proxy's idle connection timeout.
  httpServer.keepAliveTimeout = 65000;
  httpServer.headersTimeout = 66000; // must be > keepAliveTimeout
  const v = readVersion();
  console.log(`Rem0te API v${v.version} (${v.commit}, built ${v.buildDate}) listening on http://127.0.0.1:${port}/api/v1`);
  console.log(`  trust proxy: ${trustedProxies} — configure TRUSTED_PROXIES if reverse proxy differs`);
}

bootstrap().catch((err) => {
  console.error('Failed to start application:', err);
  process.exit(1);
});
