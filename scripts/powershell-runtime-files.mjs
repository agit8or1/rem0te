#!/usr/bin/env node
/**
 * The PowerShell the API assembles at run time, written out for
 * PSScriptAnalyzer (0.236, §231; docs/security-scans.md).
 *
 *   node scripts/powershell-runtime-files.mjs --out DIR --api-dist apps/api/dist
 *
 * scripts/powershell-files.mjs covers the tracked PowerShell and what
 * windows-script.ts builds on its own (the installers and the heartbeat,
 * whose diagnostics, monitoring, palette and snapshot blocks are part of the
 * heartbeat). This covers the rest of the PowerShell the server hands to a
 * Windows computer, built from the compiled API with fixed, synthetic inputs
 * (example.com, pattern keys and tokens): no database, no network, no
 * Nest application. Each is written into DIR and printed, one path a line:
 *
 *   rustdesk-setup.ps1               RustdeskService.buildSetupCmd, the body
 *                                    under the .cmd's marker (setup.cmd)
 *   rustdesk-connect.ps1             buildConnectCmd, the same (Connect)
 *   rustdesk-technician-check.ps1    buildTechnicianCheckCmd, the same
 *   rustdesk-elevated-repair.ps1     elevatedRepairScript, which setup and
 *                                    Connect carry base64 and run elevated
 *   rustdesk-cmd-loaders.ps1         the one line each .cmd hands to
 *                                    powershell -Command to read its body
 *   agent-migration.ps1              buildMigrationScript (windows.ps1,
 *                                    signed_only with portal migration)
 *   agent-migration-unavailable.ps1  MIGRATION_UNAVAILABLE
 *   signed-install-token.ps1         buildSignedInstallScript (windows.ps1
 *                                    with an enrolment token)
 *   signed-only-refusal.ps1          SIGNED_ONLY_REFUSAL (windows.ps1)
 *   standard-install-closed.ps1      STANDARD_INSTALL_CLOSED (windows.ps1)
 *   operator-commands.ps1            the PowerShell commands the console
 *                                    shows a person to run (repair plan,
 *                                    standard-agent retirement, token
 *                                    reinstall), one a line
 *   starter-NN.ps1                   each script of the library's starter
 *                                    catalog (STARTER_SCRIPTS), the rows the
 *                                    library seeds into the database
 *
 * Not covered, because nothing static holds them: a library script a person
 * writes (a database row), what a person types into a background terminal,
 * and the PowerShell the Go agent itself runs (tools/windows-installer); see
 * docs/security-scans.md.
 *
 * Exits 1, printing nothing, when a module or export is missing or a body
 * cannot be built: a scan of nothing is not a clean scan.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The fixed names (starter-NN.ps1 aside) the gate requires in the list. */
export const RUNTIME = [
  'rustdesk-setup.ps1', 'rustdesk-connect.ps1', 'rustdesk-technician-check.ps1', 'rustdesk-elevated-repair.ps1', 'rustdesk-cmd-loaders.ps1',
  'agent-migration.ps1', 'agent-migration-unavailable.ps1', 'signed-install-token.ps1', 'signed-only-refusal.ps1', 'standard-install-closed.ps1',
  'operator-commands.ps1',
];
/** The starter catalog has 26 scripts in 0.236; fewer than this is a catalog that failed to load. */
export const MIN_STARTER_SCRIPTS = 25;
const MARKER = '::REM0TE-PS-BODY::';

/** The PowerShell under a Connect-style .cmd's marker, and the loader line that reads it. */
export function cmdParts(cmd) {
  const at = cmd.lastIndexOf(`\r\n${MARKER}\r\n`);
  if (at < 0) throw new Error('no script marker in the .cmd');
  const body = cmd.slice(at + MARKER.length + 4).replace(/\r\n$/, '');
  const m = /^powershell -NoProfile -ExecutionPolicy Bypass -Command "([^"\r\n]+)"\r?$/m.exec(cmd.slice(0, at));
  if (!m) throw new Error('no powershell -Command loader in the .cmd');
  if (body.length < 500) throw new Error('the .cmd\'s PowerShell body is implausibly short');
  return { body: `${body}\n`, loader: m[1] };
}

/** Synthetic values only: example.com, and a key, digests and tokens that are patterns, not secrets. */
export const SYNTHETIC = {
  host: 'remote.example.com',
  key: `${'A'.repeat(43)}=`,
  sha: 'a'.repeat(64),
  claimToken: '0'.repeat(32),
  telemetryToken: '0'.repeat(48),
  version: '1.4.6',
};

export function runtimePowerShell(apiDist) {
  const dist = resolve(apiDist);
  const need = (p) => {
    const f = join(dist, p);
    if (!existsSync(f)) throw new Error(`${p} is not in ${apiDist} (build the API first: nest build)`);
    return createRequire(import.meta.url)(f);
  };
  const { RustdeskService } = need('common/rustdesk.service.js');
  const mig = need('update-trust/agent-migration.js');
  const pub = need('public/public.controller.js');
  const { REPAIR_COMMANDS } = need('remote-health/repair.js');
  const { STANDARD_RETIRE_COMMAND } = need('common/agent-identity.js');
  const { AgentUpgradeService } = need('agent-upgrade/agent-upgrade.service.js');
  const { STARTER_SCRIPTS } = need('script-library/starter-catalog.js');
  const S = SYNTHETIC;
  for (const [n, v] of Object.entries({ RustdeskService, buildMigrationScript: mig.buildMigrationScript, MIGRATION_UNAVAILABLE: mig.MIGRATION_UNAVAILABLE,
    buildSignedInstallScript: mig.buildSignedInstallScript, SIGNED_ONLY_REFUSAL: pub.SIGNED_ONLY_REFUSAL, STANDARD_INSTALL_CLOSED: pub.STANDARD_INSTALL_CLOSED,
    REPAIR_COMMANDS, STANDARD_RETIRE_COMMAND, AgentUpgradeService, STARTER_SCRIPTS })) {
    if (v === undefined) throw new Error(`${n} is not exported`);
  }

  // The service's builders read nothing from the database; the Prisma
  // client is never touched, so a stand-in is enough.
  const rd = new RustdeskService({});
  const config = {
    host: S.host, key: S.key, configArg: `host=${S.host},key=${S.key},api=,relay=${S.host},`,
    exeName: RustdeskService.configuredExeName(S.host, S.key),
  };
  const clientUrl = `https://${S.host}/api/v1/downloads/rustdesk/client.exe`;
  const setup = cmdParts(rd.buildSetupCmd(config, S.version, clientUrl, S.sha));
  const connect = cmdParts(rd.buildConnectCmd({
    config, peerId: '123456789', password: 'synthetic-password', endpointName: 'EXAMPLE-PC', clientDownloadUrl: clientUrl,
    clientVersion: S.version, clientSha256: S.sha, telemetry: { url: `https://${S.host}/api/v1/sessions/telemetry`, token: S.telemetryToken },
  }));
  const check = cmdParts(rd.buildTechnicianCheckCmd({ config, reportUrl: `https://${S.host}/api/v1/diagnostics/technician-report`, token: S.telemetryToken, expectedVersion: S.version }));

  // What a person is shown to run. The rescue command's `<portal host>` is
  // what repairPlan() substitutes when the server knows its host.
  const ps = Object.entries(REPAIR_COMMANDS).filter(([, c]) => c.shell === 'powershell');
  if (ps.length < 5) throw new Error(`only ${ps.length} PowerShell repair commands`);
  const tokenCommand = AgentUpgradeService.prototype.windowsTokenCommand.call({ urls: { api: () => `https://${S.host}` } });
  const operator = [
    '# The PowerShell commands the console shows a person to run (0.236, scripts/powershell-runtime-files.mjs).',
    ...ps.map(([id, c]) => `# ${id}\n${c.text.replace('<portal host>', S.host)}`),
    `# STANDARD_RETIRE_COMMAND\n${STANDARD_RETIRE_COMMAND}`,
    `# AgentUpgradeService.windowsTokenCommand\n${tokenCommand}`,
  ].join('\n');

  if (!Array.isArray(STARTER_SCRIPTS) || STARTER_SCRIPTS.length < MIN_STARTER_SCRIPTS) throw new Error(`only ${STARTER_SCRIPTS?.length ?? 0} starter scripts`);
  const files = {
    'rustdesk-setup.ps1': setup.body,
    'rustdesk-connect.ps1': connect.body,
    'rustdesk-technician-check.ps1': check.body,
    'rustdesk-elevated-repair.ps1': `${RustdeskService.elevatedRepairScript(config, S.version, S.sha)}\n`,
    'rustdesk-cmd-loaders.ps1': `${[...new Set([setup.loader, connect.loader, check.loader])].join('\n')}\n`,
    'agent-migration.ps1': mig.buildMigrationScript(S.host, S.sha),
    'agent-migration-unavailable.ps1': mig.MIGRATION_UNAVAILABLE,
    'signed-install-token.ps1': mig.buildSignedInstallScript(S.host, S.sha, S.claimToken),
    'signed-only-refusal.ps1': pub.SIGNED_ONLY_REFUSAL,
    'standard-install-closed.ps1': pub.STANDARD_INSTALL_CLOSED,
    'operator-commands.ps1': `${operator}\n`,
  };
  STARTER_SCRIPTS.forEach((s, i) => {
    if (typeof s?.content !== 'string' || s.content.trim() === '') throw new Error(`starter script ${i} has no content`);
    files[`starter-${String(i + 1).padStart(2, '0')}.ps1`] = s.content;
  });
  for (const n of RUNTIME) if (typeof files[n] !== 'string' || files[n].trim() === '') throw new Error(`${n} came out empty`);
  return files;
}

export function writeRuntimePowerShell(dir, apiDist) {
  const files = runtimePowerShell(apiDist);
  mkdirSync(dir, { recursive: true });
  return Object.entries(files).map(([n, text]) => {
    const f = join(dir, n);
    writeFileSync(f, text);
    return f;
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const argv = process.argv.slice(2);
    const o = argv.indexOf('--out'), d = argv.indexOf('--api-dist');
    if (o < 0 || !argv[o + 1] || d < 0 || !argv[d + 1]) throw new Error('usage: --out DIR --api-dist DIR');
    process.stdout.write(`${writeRuntimePowerShell(resolve(argv[o + 1]), argv[d + 1]).join('\n')}\n`);
  } catch (e) {
    console.error(`powershell-runtime-files: ${e.message}`);
    process.exit(1);
  }
}
