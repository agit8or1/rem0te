#!/usr/bin/env node
/**
 * Unit proof of 0.189 (§179): R06 RustDesk and remote access, the agent
 * review's server-side fixes, and ClientSt0r's proposed features switched off
 * until both peers ship them.
 *
 *   cd apps/api && npx nest build && node scripts/unit-security-audit-0189.mjs
 *
 * Reads the compiled `dist`. Runs the Linux/macOS download prelude under
 * bash against files in a temporary folder; touches no database or network.
 */
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = (...p) => require(path.join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(path.join(here, '..', 'src', ...p), 'utf8');
const repo = path.join(here, '..', '..', '..');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

delete process.env.CLIENTST0R_PROPOSED_FEATURES;

// ── ClientSt0r proposed features: the switch ────────────────────────────────
{
  const pf = dist('integration', 'proposed-features.js');
  // 0.282 (§289): device_identity_v1 (P29) is the fourth, and 0.289 (§296): inventory_snapshots_v1 (P24) the fifth,
  // each off unless switched on (pinned list changed, disclosed; unioned at integration of stack-1237).
  // 0.293 (§300): actions_r8_v1 (P25) is the sixth, off unless switched on (pinned list changed, disclosed; unioned at integration of stack-1238).
  // 0.294 (§301): alert_events_r5 (P13/P26) is the seventh (pinned list changed, disclosed; unioned at integration of stack-1238); revision 5 also needs the peer's declared revision (unit-alert-r5.mjs).
  // 0.295 (§302): ticket_state_v1 (P27) and proposal_events_v1 (P28) are the eighth and ninth (pinned list changed, disclosed; unioned at integration of stack-1238).
  // 0.296 (§303): period_summary_v1 (P32) and summary_assets_v1 (P33) are the tenth and eleventh (pinned list changed, disclosed; unioned at integration of stack-1238).
  check('eleven proposed features, in order', JSON.stringify(pf.PROPOSED_FEATURES) === JSON.stringify(['device_timeline_v1', 'ticket_create_request_v1', 'security_findings_v1', 'device_identity_v1', 'inventory_snapshots_v1', 'actions_r8_v1', 'alert_events_r5', 'ticket_state_v1', 'proposal_events_v1', 'period_summary_v1', 'summary_assets_v1']));
  const all = { inference_tasks: [{ task: 'device_timeline_v1' }, { task: 'ticket_triage_v1' }], features: ['ticket_create_request_v1', 'security_findings_v1', 'device_identity_v1', 'inventory_snapshots_v1', 'actions_r8_v1', 'alert_events_r5', 'ticket_state_v1', 'proposal_events_v1', 'period_summary_v1', 'summary_assets_v1', 'something_new_v9'] };
  for (const f of pf.PROPOSED_FEATURES) {
    check(`${f}: off with no switch, whatever the peer lists`, pf.proposedFeatureOn(f, {}) === false && pf.proposedFeatureActive(f, all, {}) === false);
    check(`${f}: off with an empty switch`, pf.proposedFeatureActive(f, all, { CLIENTST0R_PROPOSED_FEATURES: '' }) === false);
    check(`${f}: off when the switch names only something else`, pf.proposedFeatureActive(f, all, { CLIENTST0R_PROPOSED_FEATURES: 'something_new_v9,on,true,1,*' }) === false);
    check(`${f}: off when the name differs in case`, pf.proposedFeatureActive(f, all, { CLIENTST0R_PROPOSED_FEATURES: f.toUpperCase() }) === false);
    check(`${f}: on and listed is active`, pf.proposedFeatureActive(f, all, { CLIENTST0R_PROPOSED_FEATURES: ` ${f} ` }) === true);
    check(`${f}: on but not listed is not`, pf.proposedFeatureActive(f, { inference_tasks: [], features: [] }, { CLIENTST0R_PROPOSED_FEATURES: f }) === false);
    check(`${f}: on with no document is not`, pf.proposedFeatureActive(f, null, { CLIENTST0R_PROPOSED_FEATURES: f }) === false);
  }
  check('the timeline is read from inference_tasks only', pf.proposedFeatureActive('device_timeline_v1', { features: ['device_timeline_v1'] }, { CLIENTST0R_PROPOSED_FEATURES: 'device_timeline_v1' }) === false);
  check('tickets are read from features only', pf.proposedFeatureActive('ticket_create_request_v1', { inference_tasks: [{ task: 'ticket_create_request_v1' }] }, { CLIENTST0R_PROPOSED_FEATURES: 'ticket_create_request_v1' }) === false);
  check('a peer listing an unknown feature switches nothing on', pf.switchedOnFeatures({ CLIENTST0R_PROPOSED_FEATURES: 'something_new_v9' }).length === 0);
  check('an oversized switch is off', pf.switchedOnFeatures({ CLIENTST0R_PROPOSED_FEATURES: `device_timeline_v1,${'x'.repeat(600)}` }).length === 0);
  check('the off message names the switch', pf.switchedOffMessage('security_findings_v1').includes('CLIENTST0R_PROPOSED_FEATURES'));
}

// ── With the switch off the peer is not even asked ──────────────────────────
{
  const tc = dist('integration', 'timeline.client.js');
  let asked = 0;
  const realGet = tc.peerCapabilities.get.bind(tc.peerCapabilities);
  tc.peerCapabilities.get = async () => { asked++; return { ok: true, doc: { inference_tasks: [{ task: 'device_timeline_v1' }], features: ['ticket_create_request_v1', 'security_findings_v1'] } }; };
  const peer = { id: 'cs', capabilitiesUrl: 'https://cs.example.com/caps', baseUrl: 'https://cs.example.com' };
  const tr = dist('integration', 'ticket-request.client.js');
  const ss = dist('integration', 'security-share.client.js');

  check('tickets: not offered with the switch off', (await tr.peerOffersTickets(peer)) === false);
  check('security: not offered with the switch off', (await ss.peerOffersSecurity(peer)).offered === false);
  check('with the switch off the capabilities document was never fetched', asked === 0, `asked ${asked}`);
  check('a ticket is never sent with the switch off', (await tr.sendTicketRequest(peer, {})).status === 'FEATURE_OFF');
  check('a security snapshot is never sent with the switch off', (await ss.sendSecuritySnapshot(peer, {})).status === 'FEATURE_OFF');
  let threw = null;
  try { await tc.requestTimeline(peer, {}); } catch (e) { threw = e.code; }
  check('a timeline is never requested with the switch off', threw === 'FEATURE_OFF');

  process.env.CLIENTST0R_PROPOSED_FEATURES = 'ticket_create_request_v1,security_findings_v1';
  check('tickets: offered with the switch on and the peer listing it', (await tr.peerOffersTickets(peer)) === true);
  check('security: offered with the switch on and the peer listing it', (await ss.peerOffersSecurity(peer)).offered === true);
  tc.peerCapabilities.get = async () => { asked++; return { ok: true, doc: { inference_tasks: [], features: ['something_new_v9'] } }; };
  check('switch on, peer lists only an unknown feature: not offered', (await tr.peerOffersTickets(peer)) === false && (await ss.peerOffersSecurity(peer)).offered === false);
  delete process.env.CLIENTST0R_PROPOSED_FEATURES;
  tc.peerCapabilities.get = realGet;

  // Every gate checks the switch before it asks the peer.
  const order = (file, a, b) => { const s = src(...file); const i = s.indexOf(a); const j = s.indexOf(b, i); return i > 0 && j > i; };
  check('timeline gate: switch before capabilities', order(['integration', 'timeline.service.ts'], 'proposedFeatureOn(TIMELINE_TASK)', 'peerCapabilities.get(peer)'));
  check('security gate: switch before peerOffersSecurity', order(['integration', 'security-share.service.ts'], 'proposedFeatureOn(SECURITY_SNAPSHOT_FEATURE)', 'peerOffersSecurity(peer)'));
  check('ClientSt0r PSA target: switch before peerOffersTickets', order(['psa', 'connectors', 'clientst0r.ts'], "proposedFeatureOn('ticket_create_request_v1')", 'peerOffersTickets(peer)'));
}

// ── R06: launcher RustDesk IDs ──────────────────────────────────────────────
{
  const { LAUNCH_PEER_ID_RE } = dist('common', 'rustdesk.service.js');
  for (const ok of ['123456789', '1234567890', 'abcdef', 'Shop-PC_01']) check(`launch id accepted: ${ok}`, LAUNCH_PEER_ID_RE.test(ok));
  for (const bad of ['--config', '-123456789', '_123456', '12345', 'a'.repeat(33), '123 456 789', '123456789;calc', '12345678\n9', '']) {
    check(`launch id refused: ${JSON.stringify(bad)}`, !LAUNCH_PEER_ID_RE.test(bad));
  }
  const s = src('launcher', 'launcher.service.ts');
  check('the launcher refuses a bad ad-hoc id at issue', s.includes("code: 'BAD_RUSTDESK_ID'") && s.indexOf('LAUNCH_PEER_ID_RE.test(adHocId)') > 0);
  check('the launcher refuses a bad id at redemption', /if \(!record\.targetRustdeskId \|\| !LAUNCH_PEER_ID_RE\.test\(record\.targetRustdeskId\)\)/.test(s));
}

// ── R06: the Connect script ─────────────────────────────────────────────────
{
  const { RustdeskService } = dist('common', 'rustdesk.service.js');
  const rd = new RustdeskService({});
  const config = { host: 'rd.example.com', key: 'A'.repeat(43) + '=', relay: 'rd.example.com', exeName: 'rustdesk-host=rd.example.com,key=K,.exe', configString: 'host=rd.example.com,key=K,api=,relay=rd.example.com,' };
  const sha = createHash('sha256').update('x').digest('hex');
  const pw = 'Pw' + randomBytes(8).toString('hex');
  const base = { config, peerId: '123456789', password: pw, endpointName: 'PC', clientDownloadUrl: 'https://portal.example.com/dl', clientVersion: '1.4.4' };
  const cmd = rd.buildConnectCmd({ ...base, clientSha256: sha });
  check('the Connect script never touches the clipboard', !/Set-Clipboard|clip\.exe|\| *clip\b/i.test(cmd));
  check('the Connect script pins the published SHA-256', cmd.includes(`$rdWant = '${sha}'`) && cmd.includes('Get-FileHash -Algorithm SHA256'));
  check('without a digest it requires a valid Authenticode signature', rd.buildConnectCmd({ ...base, clientSha256: null }).includes("$rdWant = ''") && cmd.includes("Get-AuthenticodeSignature -LiteralPath $f).Status -eq 'Valid'"));
  check('a cached copy is checked again before use', cmd.includes('if ($cached -and -not (& $rdVerify $pexe))'));
  check('a download that fails the check is deleted, not used', cmd.includes('if (& $rdVerify $part) { $ok = $true; break }'));
  const evil = rd.buildConnectCmd({ ...base, clientSha256: "x'; calc; '" });
  check('a malformed digest is never interpolated', !evil.includes('calc') && evil.includes("$rdWant = ''"));
  check('the password is not in plain text in the file', !cmd.includes(pw));
  check('a peer id starting with "-" is refused', (() => { try { rd.buildConnectCmd({ ...base, peerId: '--password' }); return false; } catch { return true; } })());

  const el = RustdeskService.elevatedRepairScript(config, '1.4.4', sha);
  check('the elevated repair copies the installer out of the user\'s folder', el.includes("Join-Path $env:SystemRoot ('Temp\\rem0te-rd-'") && el.includes('Copy-Item -LiteralPath $exe -Destination $copy'));
  check('and checks the copy before running it', el.indexOf("$wantSha = '" + sha + "'") > 0 && el.indexOf('Get-FileHash -Algorithm SHA256 -LiteralPath $copy') < el.indexOf("Start-Process -FilePath $exe -ArgumentList '--silent-install'"));
  check('a copy that fails is never run', el.includes("$exe = ''"));
  check('the elevated repair ignores a malformed digest', RustdeskService.elevatedRepairScript(config, '1.4.4', "'; calc").includes("$wantSha = ''"));
  check('the cached client download checks GitHub\'s digest', /const want = await this\.windowsClientSha256\(version\);[\s\S]*got !== want[\s\S]*fs\.renameSync\(tmp, target\)/.test(src('common', 'rustdesk.service.ts')));
}

// ── Agent review: Linux and macOS installers ────────────────────────────────
{
  const pd = dist('public', 'posix-download.js');
  // 0.204 (§197): the installer templates moved, unchanged, to posix-installers.ts.
  const pub = src('public', 'public.controller.ts') + src('public', 'posix-installers.ts');
  check('no fixed download name in /tmp remains', !pub.includes('/tmp/rustdesk-install.deb') && !pub.includes('TMP_DMG="/tmp/rustdesk.dmg"'));
  check('both installers verify before installing', (pub.match(/rem0te_verify "\\\$\{TMP_(DEB|DMG)\}"/g) || []).length === 2);
  check('asset names', pd.posixAssetName('linux', '1.4.4', 'aarch64') === 'rustdesk-1.4.4-aarch64.deb' && pd.posixAssetName('macos', '1.4.4', 'x86_64') === 'rustdesk-1.4.4-x86_64.dmg');
  check('a malformed digest is empty', pd.cleanDigest('"; rm -rf /') === '' && pd.cleanDigest(null) === '' && pd.cleanDigest('A'.repeat(64)) === '');

  const bash = spawnSync('bash', ['--version']);
  if (bash.status === 0) {
    const dir = mkdtempSync(path.join(tmpdir(), 'r0189-'));
    try {
      const file = path.join(dir, 'pkg');
      writeFileSync(file, 'package bytes');
      const good = createHash('sha256').update('package bytes').digest('hex');
      const run = (want, tamper = false) => {
        const prelude = pd.posixVerifiedDownloadPrelude({ x86_64: want, aarch64: null });
        const sh = `set -euo pipefail\nexport TMPDIR='${dir}'\n${prelude}\ncp '${file}' "\${REM0TE_DL_DIR}/p"\n${tamper ? `printf x >> "\${REM0TE_DL_DIR}/p"\n` : ''}echo "DIR=\${REM0TE_DL_DIR}"\nstat -c %a "\${REM0TE_DL_DIR}" 2>/dev/null || stat -f %Lp "\${REM0TE_DL_DIR}"\nrem0te_verify "\${REM0TE_DL_DIR}/p" "\${REM0TE_RD_SHA_x86_64}"\necho INSTALLED\n`;
        const r = spawnSync('bash', ['-c', sh], { encoding: 'utf8' });
        const d = /DIR=(\S+)/.exec(r.stdout)?.[1];
        return { status: r.status, out: r.stdout + r.stderr, dir: d };
      };
      const ok = run(good);
      check('a matching package is installed', ok.status === 0 && ok.out.includes('INSTALLED') && ok.out.includes('Checksum verified'), ok.out);
      check('the download folder is private (700)', /\n700\n/.test(ok.out), ok.out);
      const bad = run(good, true);
      check('a changed package stops the script', bad.status === 1 && !bad.out.includes('INSTALLED') && bad.out.includes('does not match'), bad.out);
      check('and removes the download folder', bad.dir && !existsSync(bad.dir));
      const none = run(null);
      check('no published digest stops the script before installing', none.status === 1 && !none.out.includes('INSTALLED') && none.out.includes('no published checksum'), none.out);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  } else {
    failures.push('bash is not available to run the installer prelude');
  }
}

// ── Caddy: one-time credentials in a query string are not logged ────────────
{
  const caddy = readFileSync(path.join(repo, 'deploy', 'caddy', 'Caddyfile'), 'utf8');
  const install = readFileSync(path.join(repo, 'deploy', 'scripts', 'install.sh'), 'utf8');
  for (const [name, text, n] of [['Caddyfile', caddy, 1], ['install.sh', install, 2]]) {
    const blocks = text.match(/request>uri multi_regexp \{[\s\S]*?\n\s*\}\n/g) || [];
    check(`${name}: every access log redacts one-time credentials in a query`, blocks.length === n && blocks.every((b) => b.includes(`"([?&](?:token|updateNonce|c|code)=)[^&#]*" "${name === 'install.sh' ? '\\' : ''}\${1}REDACTED"`)));
    check(`${name}: and in the path of an install, support-status or enrolment link`, blocks.every((b) => b.includes('public/install/(?:win|linux|mac)|public/support/status|mdm/apple/enroll')));
    check(`${name}: no unfiltered json access log`, !/output file \/var\/log\/caddy\/reboot-remote\.log\s*\n\s*format json/.test(text));
  }
}

if (failures.length) {
  console.error(`unit-security-audit-0189: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-security-audit-0189: ${passed} passed`);
