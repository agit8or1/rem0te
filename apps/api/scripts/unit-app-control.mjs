#!/usr/bin/env node
/**
 * Application control (0.269, §272, sec.application-control): AppLocker on
 * Windows, audit mode by default — the portal half.
 *
 *   - the catalog entries: windows.applocker.apply@1 and .enforce@1, high
 *     impact, one device, never direct (the signer's validatePlanAction refuses
 *     a direct plan), enforce carries the destructive banner, both rolled back
 *     through apply, the agent's same flags;
 *   - the policy is composed only from closed rule rows: publisher, a safe
 *     allow path, a file hash, plus the default rules in every collection;
 *     the parameters carry the rows and the SHA-256 and length of exactly that
 *     composition, so a free-form XML, a user-writable path, a deny by path,
 *     a missing default or a mismatched hash is refused at the portal and the
 *     signer; enforce changes only modes of the audited policy;
 *   - the agent's vocabulary is the same, character for character;
 *   - the refusal reasons the console explains are the agent's own;
 *   - the confirm keys are off by default;
 *   - app_control_audit: a read-only palette key, person-requested only, its
 *     sanitiser, its PowerShell inside §86's guard;
 *   - who sets AppLocker, the events and what they can become, and enforcement
 *     readiness: unknown is never ready, enforcement needs the audit period,
 *     a fresh read and a recorded review.
 *
 * No database, no signer, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const al = require(path.join(dist, 'actions/applocker-policy.js'));
const ac = require(path.join(dist, 'app-control/app-control.js'));
const diag = require(path.join(dist, 'diagnostics-catalog/catalog.js'));
const sched = require(path.join(dist, 'diagnostics-catalog/security-schedule.js'));
const confirm = require(path.join(dist, 'security-controls/confirm-catalog.js'));
const ws = require(path.join(dist, 'public/windows-script.js'));
const goPath = path.join(ROOT, 'tools/windows-installer/internal/action/applocker.go');
const goSrc = existsSync(goPath) ? readFileSync(goPath, 'utf8') : '';
const goCat = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/catalog.go'), 'utf8');
const actSvc = readFileSync(path.join(ROOT, 'apps/api/src/actions/actions.service.ts'), 'utf8');
const svcSrc = readFileSync(path.join(ROOT, 'apps/api/src/app-control/app-control.service.ts'), 'utf8');
const mig = readFileSync(path.join(ROOT, 'apps/api/prisma/migrations/0216_application_control/migration.sql'), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const sha = (s) => createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');

const PUB = { kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Chrome', publisher: 'O=GOOGLE LLC, L=MOUNTAIN VIEW, S=CALIFORNIA, C=US', product: 'GOOGLE CHROME', binary: 'CHROME.EXE', versionLow: '120.0.0.0', versionHigh: '*' };
const HASH = { kind: 'hash', collection: 'Exe', action: 'Deny', principal: 'everyone', name: 'Bad tool', hash: `0x${'AB'.repeat(32)}`, fileName: 'bad.exe', fileLength: 4096 };
const PATH = { kind: 'path', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Vendor', path: '%PROGRAMFILES%\\Vendor\\*' };
const applyParams = (collections, rules) => { const c = al.composePolicy(collections, rules); return { collections, rules, policySha256: c.sha256, policyBytes: c.bytes }; };

// ── The catalog entries ────────────────────────────────────────────────────
const A = cat.APPLOCKER_APPLY, E = cat.APPLOCKER_ENFORCE;
check('two actions after the update uninstall, (0.267) removable storage and (0.268) the local administrator rotation, before the Linux actions', cat.CATALOG[16] === A && cat.CATALOG[17] === E && cat.CATALOG[13] === cat.UPDATE_UNINSTALL && cat.CATALOG[14] === cat.REMOVABLE_STORAGE && cat.CATALOG[15] === cat.LOCAL_ADMIN_ROTATE && cat.CATALOG[18] === cat.DISK_CLEANUP && cat.CATALOG[19] === cat.LINUX_HEALTH_CHECK && A.id === 'windows.applocker.apply' && E.id === 'windows.applocker.enforce' && A.version === 1 && E.version === 1, String(cat.CATALOG.length));
// 0.293 (§300): nineteen with disk cleanup, still under both caps (32).
// 0.269 (integration): the heartbeat carries every Windows action the agent runs. With eighteen, the old cap of 16
// refused the heartbeat (the DTO) or dropped the last two (the script's Select-Object), so AppLocker was never offered.
{
  const winCount = cat.CATALOG.filter((x) => x.platform === undefined).length;
  const dto = readFileSync(path.join(ROOT, 'apps/api/src/enrollment/dto/enrollment.dto.ts'), 'utf8');
  const dtoMax = Number((/@ArrayMaxSize\((\d+)\) @IsString\(\{ each: true \}\) @Matches\(\/\^\[a-z0-9\.\]\{3,64\}@\[0-9\]\{1,4\}\$\/, \{ each: true \}\) agentActions\?/.exec(dto) ?? [])[1]);
  const script = ws.buildSignedWindowsScript('0.269.0');
  const psMax = Number((/\$acts = @\(@\(\$ast\.actions\)[^\n]*Select-Object -First (\d+)/.exec(script) ?? [])[1]);
  check('the heartbeat takes every Windows action the agent runs: the DTO and the script both allow at least the catalog\'s Windows count', winCount === 19 && dtoMax >= winCount && psMax >= winCount, `windows ${winCount}, dto ${dtoMax}, script ${psMax}`);
}
check('high impact anywhere, one device, not from the Actions tab, not offered to ClientSt0r',
  [A, E].every((a) => a.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && a.maxTargets === 1 && a.direct === false && a.integration === false && /Application control/.test(a.indirectVia)));
check('never direct, both (owner decision 2026-12-22: two approvers); enforce carries the destructive banner, apply does not',
  A.neverDirect === true && E.neverDirect === true && A.destructive === undefined && E.destructive === cat.APPLOCKER_ENFORCE_DESTRUCTIVE && /blocks every program/.test(E.destructive));
check('both are rolled back through apply (the audit-only policy), and safe to repeat',
  A.rollback.kind === 'inverse' && A.rollback.via === A.id && E.rollback.kind === 'inverse' && E.rollback.via === A.id && A.repeat.safe && E.repeat.safe && /audit/i.test(E.rollback.how));
const good = applyParams(['Exe', 'Msi'], [PUB, HASH, PATH]);
const vp = (a, params, policy) => cat.validatePlanAction({ action: { id: a.id, version: 1 }, params, targets: [{ endpointId: 'e', rustdeskId: '123456789', deviceClass: 'WORKSTATION' }], artifact: { target: 'windows/rem0te-agent.exe' }, policy, window: { notBefore: '2026-12-22T10:00:00Z', notAfter: '2026-12-22T11:00:00Z' } });
check('validatePlanAction (the portal and the signer) refuses a direct plan for either', vp(A, good, { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' }).reason === 'direct_not_allowed');
check('and one approver is not enough', vp(A, good, { risk: 'high', approvalsRequired: 1, customerSignoff: false }).reason === 'too_few_approvals_required');
check('two approvers, signed mode: accepted', vp(A, good, { risk: 'high', approvalsRequired: 2, customerSignoff: false }).ok === true);
check('the warnings: replaces the local policy, audit only, the service, rollback, never fights another manager, unproven',
  [/replaces the device's local AppLocker policy/, /Application Identity service/, /rollback for enforcement/, /never fights another manager/, /simulated Windows only/].every((re) => A.warnings.some((w) => re.test(w))), j(A.warnings));
check('enforce warns that software will be blocked, and how to roll back', [/blocks every program/, /Return to audit mode/, /would have been blocked/].every((re) => E.warnings.some((w) => re.test(w))));

// ── The closed parameters ───────────────────────────────────────────────────
const P = cat.AppLockerApplyParams, PE = cat.AppLockerEnforceParams;
check('a composed policy is accepted', P.safeParse(good).success);
check('a hash that is not the composition\'s is refused', !P.safeParse({ ...good, policySha256: 'f'.repeat(64) }).success && !P.safeParse({ ...good, policyBytes: good.policyBytes + 1 }).success);
check('a free-form XML (or any other key) is refused', !P.safeParse({ ...good, xml: '<AppLockerPolicy/>' }).success && !P.safeParse({ ...good, policy: 'x' }).success);
const hostileRows = [
  { ...PATH, path: '%USERPROFILE%\\*' }, { ...PATH, path: '%OSDRIVE%\\Users\\*' }, { ...PATH, path: '%TEMP%\\*' }, { ...PATH, path: 'C:\\Tools\\*' },
  { ...PATH, path: '%PROGRAMFILES%\\..\\Users\\*' }, { ...PATH, path: '%PROGRAMFILES%\\a\\b\\*' }, { ...PATH, path: '%REMOVABLE%\\*' }, { ...PATH, path: '\\\\server\\share\\*' },
  { ...PATH, action: 'Deny', path: '%WINDIR%\\*' }, { ...PATH, collection: 'Exe', path: '%WINDIR%\\Installer\\*' },
  { ...PUB, publisher: 'O=EVIL" /><FilePathRule' }, { ...PUB, publisher: '*' }, { ...PUB, product: '*', binary: 'X.EXE' }, { ...PUB, versionLow: '2.0.0.0', versionHigh: '1.0.0.0' }, { ...PUB, versionLow: '70000.0.0.0' },
  { ...HASH, hash: `0x${'ab'.repeat(32)}` }, { ...HASH, hash: 'AB'.repeat(32) }, { ...HASH, fileName: '..\\x.exe' },
  { ...PUB, principal: 'S-1-5-18' }, { ...PUB, name: 'x<y>' }, { ...PUB, extra: 1 }, { ...PUB, kind: 'certificate' },
];
check('every hostile row is refused (user-writable, temp, other roots, traversal, nested, removable, UNC, deny by path, wrong collection, XML injection, wildcard signer, bad versions, hash case, folders, SIDs, names, extra fields, other kinds)',
  hostileRows.every((r) => !al.RuleRow.safeParse(r).success && !al.composePolicy(['Exe', 'Msi'], [r]).ok), j(hostileRows.filter((r) => al.RuleRow.safeParse(r).success)));
check('a row for a collection the policy does not cover is refused', !al.composePolicy(['Msi'], [PUB]).ok);
check('a row twice, or a row that repeats a default rule, is refused',
  !al.composePolicy(['Exe'], [PUB, { ...PUB, name: 'again' }]).ok && !al.composePolicy(['Exe'], [{ ...PATH, path: '%WINDIR%\\*' }]).ok);
check('at most sixty rows', al.AL_MAX_RULES === 60 && !al.composePolicy(['Exe'], Array.from({ length: 61 }, (_, i) => ({ ...HASH, name: `h${i}`, hash: `0x${i.toString(16).padStart(64, '0').toUpperCase()}` }))).ok);
check('collections once, in order', !al.composePolicy(['Msi', 'Exe'], []).ok && !al.composePolicy(['Exe', 'Exe'], []).ok && !al.composePolicy([], []).ok && !al.composePolicy(['Driver'], []).ok);
const enf = (() => { const a = al.composePolicy(['Exe', 'Msi'], [PUB]); const c = al.composePolicy(['Exe', 'Msi'], [PUB], ['Exe']); return { collections: ['Exe', 'Msi'], rules: [PUB], enforce: ['Exe'], auditedSha256: a.sha256, policySha256: c.sha256, policyBytes: c.bytes }; })();
check('enforce: the audited policy with only the chosen modes Enabled is accepted', PE.safeParse(enf).success);
check('enforce: an audited hash of another policy, a collection outside it, or the audit-only hash as the policy are refused',
  !PE.safeParse({ ...enf, auditedSha256: 'a'.repeat(64) }).success && !PE.safeParse({ ...enf, enforce: ['Script'] }).success && !PE.safeParse({ ...enf, policySha256: enf.auditedSha256 }).success);
check('apply refuses an Enabled collection: its parameters have no enforce, and the hash is of the AuditOnly composition', !P.safeParse({ ...good, enforce: ['Exe'] }).success);

// ── The composition ─────────────────────────────────────────────────────────
const c1 = al.composePolicy(['Exe', 'Msi', 'Script', 'Dll', 'Appx'], [PUB]);
check('deterministic: the same rows compose the same bytes', c1.ok && c1.sha256 === al.composePolicy(['Exe', 'Msi', 'Script', 'Dll', 'Appx'], [PUB]).sha256 && sha(c1.xml) === c1.sha256 && Buffer.byteLength(c1.xml) === c1.bytes);
check('every collection AuditOnly, in order; the defaults in each (3+3+3+3+1) plus the row', c1.ruleCount === 14 && (c1.xml.match(/EnforcementMode="AuditOnly"/g) ?? []).length === 5 && !/Enabled/.test(c1.xml) && /^<AppLockerPolicy Version="1"><RuleCollection Type="Exe"/.test(c1.xml));
check('the lockout guard: administrators may run anything in Exe, Msi, Script and Dll; everyone the Windows folder',
  ['Exe', 'Script', 'Dll'].every((c) => al.DEFAULT_RULES[c].some((d) => d.principal === 'administrators' && d.path === '*')) && al.DEFAULT_RULES.Msi.some((d) => d.principal === 'administrators' && d.path === '*.*')
  && al.DEFAULT_RULES.Exe.some((d) => d.principal === 'everyone' && d.path === '%WINDIR%\\*') && (c1.xml.match(/UserOrGroupSid="S-1-5-32-544"/g) ?? []).length === 4);
check('no comment, DOCTYPE, processing instruction or namespace is ever written', !/<!|<\?|xmlns/.test(c1.xml));
check('every rule carries Rem0te\'s description and a GUID id', (c1.xml.match(/Description="Managed by Rem0te"/g) ?? []).length === 14 && (c1.xml.match(/Id="[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"/g) ?? []).length === 14);
check('a signer with an ampersand is escaped', /PublisherName="O=AT&amp;T INC\., C=US"/.test(al.composePolicy(['Exe'], [{ ...PUB, publisher: 'O=AT&T INC., C=US' }]).xml));
check('enforce sets exactly the chosen collections Enabled', (() => { const c = al.composePolicy(['Exe', 'Msi'], [], ['Msi']); return c.ok && /Type="Exe" EnforcementMode="AuditOnly"/.test(c.xml) && /Type="Msi" EnforcementMode="Enabled"/.test(c.xml); })());
check('a policy over 64 KiB is refused', al.AL_MAX_POLICY_BYTES === 65536);
check('pathAllowed: the closed list', al.pathAllowed('%WINDIR%\\*', 'Exe') && al.pathAllowed('%PROGRAMFILES%\\*', 'Dll') && al.pathAllowed('%PROGRAMFILES%\\Contoso App\\*', 'Exe') && al.pathAllowed('%WINDIR%\\Installer\\*', 'Msi') && !al.pathAllowed('%WINDIR%\\Installer\\*', 'Exe') && !al.pathAllowed('%PROGRAMFILES%\\..\\*', 'Exe') && !al.pathAllowed('%PROGRAMFILES%\\.\\*', 'Exe'));
check('parseFqbn: an event\'s signer, product, binary and version; unsigned ("-") or odd is null',
  j(al.parseFqbn('O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US\\MICROSOFT® WINDOWS® OPERATING SYSTEM\\NOTEPAD.EXE\\10.0.19041.1')) === j({ publisher: 'O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US', product: 'MICROSOFT® WINDOWS® OPERATING SYSTEM', binary: 'NOTEPAD.EXE', version: '10.0.19041.1' })
  && al.parseFqbn('-') === null && al.parseFqbn('O=X\\P\\B') === null && al.parseFqbn('O=X\\*\\B\\1.0.0.0') === null);

// ── The agent's copy ────────────────────────────────────────────────────────
check('the agent declares both: one target, high, inverse rollback via windows.applocker.apply, repeatable',
  /AppLockerApplyAction\s+= "windows\.applocker\.apply"/.test(goSrc) && /AppLockerEnforceAction\s+= "windows\.applocker\.enforce"/.test(goSrc)
  && /ID: "windows\.applocker\.apply", Version: 1, MaxTargets: 1,[\s\S]{0,400}?Risk:\s+func\(int, int\) string \{ return "high" \},[\s\S]{0,300}?Rollback:\s+Rollback\{Kind: RollbackInverse, Via: "windows\.applocker\.apply"\},\s*Repeatable:\s+true,/.test(goCat)
  && /ID: "windows\.applocker\.enforce", Version: 1, MaxTargets: 1,[\s\S]{0,400}?Risk:\s+func\(int, int\) string \{ return "high" \},[\s\S]{0,300}?Rollback:\s+Rollback\{Kind: RollbackInverse, Via: "windows\.applocker\.apply"\},\s*Repeatable:\s+true,/.test(goCat));
const lit = (re) => re.source.replace(/\\/g, '\\\\');
check('the agent\'s vocabulary is the portal\'s, character for character (names, signers, products, versions, hashes, file names, Program Files folders)',
  goSrc.length > 0 && [al.AL_NAME_RE, al.AL_PUBLISHER_RE, al.AL_PRODUCT_RE, al.AL_VERSION_RE, al.AL_HASH_RE, al.AL_FILENAME_RE, al.AL_PF_FOLDER_RE].every((re) => goSrc.includes(re.source) || goSrc.includes(lit(re))),
  [al.AL_NAME_RE, al.AL_PUBLISHER_RE, al.AL_PRODUCT_RE, al.AL_VERSION_RE, al.AL_HASH_RE, al.AL_FILENAME_RE, al.AL_PF_FOLDER_RE].filter((re) => !goSrc.includes(re.source) && !goSrc.includes(lit(re))).map((re) => re.source).join(' | '));
check('the agent\'s default rules are the portal\'s', goSrc.includes('%WINDIR%\\\\Installer\\\\*') || goSrc.includes('`%WINDIR%\\Installer\\*`') || goSrc.includes('%WINDIR%\\Installer\\*'));
check('every reason the console explains is one the agent gives', Object.keys(cat.APPLOCKER_REFUSALS).every((r) => goSrc.includes(`"${r}"`)), Object.keys(cat.APPLOCKER_REFUSALS).filter((r) => !goSrc.includes(`"${r}"`)).join());
check('the agent refuses a direct plan itself', /direct_not_allowed/.test(goSrc));

// ── Delivery: the XML beside the envelope ───────────────────────────────────
check('the portal hands over the XML composed again from the signed plan\'s own rows, only when it hashes to policySha256',
  /job\.actionId === APPLOCKER_APPLY\.id \|\| job\.actionId === APPLOCKER_ENFORCE\.id/.test(actSvc) && /\(job\.plan as unknown as Plan \| null\)\?\.params/.test(actSvc) && /c\?\.ok && c\.sha256 === p\.policySha256 \? \{ script: \{ content: Buffer\.from\(c\.xml, 'utf8'\)\.toString\('base64'\) \} \} : \{\}/.test(actSvc));
check('the service builds plans only through ActionsService.createPlan, and the XML is never taken from a request',
  (svcSrc.match(/this\.actions\.createPlan\(/g) ?? []).length === 3 && !/body\.xml|\.xml\b.*req|policyXml/.test(svcSrc));

// ── The confirm keys ────────────────────────────────────────────────────────
const keys = confirm.CONFIRM_CATALOG.filter((x) => x.key.startsWith('appcontrol.'));
check('appcontrol.rules, .apply and .enforce are confirm keys, off by default', j(keys.map((x) => [x.key, x.default])) === j([['appcontrol.rules', 'off'], ['appcontrol.apply', 'off'], ['appcontrol.enforce', 'off']]));

// ── app_control_audit ───────────────────────────────────────────────────────
const entry = diag.catalogEntry('app_control_audit');
check('app_control_audit: a read-only security key needing computers:event_logs, agent 0.269, simulated only, the last key',
  entry && entry.risk === 'read_only' && entry.capability === 'computers:event_logs' && entry.minAgent === '0.269.0' && entry.evidence === 'simulated_only' && entry.group === 'security' && diag.DIAGNOSTIC_KEYS[diag.DIAGNOSTIC_KEYS.length - 1] === 'app_control_audit' && diag.DIAGNOSTIC_KEYS.length === 27);
check('0216 leaves 0113\'s automatic CHECK alone and adds the key to the catalog',
  !/automatic/i.test(mig.split('\n').filter((l) => !l.startsWith('--')).join('\n')) && /'security_baseline',\s*'app_control_audit'\s*\)\);/.test(mig));
// 0.303 (sec.application-control-scheduled-audit, the owner's decision of 2026-12-27): asked for daily with no requester,
// only on a computer under an application-control policy; 0244 re-makes 0113's CHECK with it as the tenth key.
{
  const m244 = readFileSync(path.join(here, '..', 'prisma', 'migrations', '0244_app_control_scheduled_audit', 'migration.sql'), 'utf8');
  const auto = [...(/ADD CONSTRAINT "DiagnosticRun_automatic_keys_only" CHECK \(\s*"requestedById" IS NOT NULL OR "key" IN \(([\s\S]*?)\)\s*\);/.exec(m244)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  check('0.303: app_control_audit is the tenth automatic key, after the nine, and 0244\'s CHECK names exactly the ten',
    sched.isAutomaticKey('app_control_audit') && sched.AUTOMATIC_KEYS.length === 10 && sched.AUTOMATIC_KEYS.at(-1) === 'app_control_audit' && j(auto) === j(sched.AUTOMATIC_KEYS)
      && /DROP CONSTRAINT "DiagnosticRun_automatic_keys_only";/.test(m244) && !/^\s*(UPDATE|DELETE|INSERT)\b/im.test(m244));
  check('0.303: it is a scheduled key but never a security scan key (no PSA re-check, no findings)', sched.isScheduledKey('app_control_audit') && !sched.isSecurityScanKey('app_control_audit') && j(sched.SCHEDULED_KEYS) === j([...sched.SECURITY_SCAN_KEYS, 'app_control_audit']));
  const id = 'c' + 'k'.repeat(24), NOW = Date.UTC(2026, 11, 27, 12);
  const H = (o = {}) => ({ lastCompletedAt: null, lastAutoRequestedAt: null, lastAutoFailed: false, open: false, ...o });
  const hist = Object.fromEntries(sched.SCHEDULED_KEYS.map((k) => [k, H()]));
  check('0.303: due only under an application-control policy', !sched.dueSecurityKeys(id, NOW, hist, () => false).includes('app_control_audit') && sched.dueSecurityKeys(id, NOW, hist, () => false, true).at(-1) === 'app_control_audit');
  check('0.303: not asked of an agent too old for it, and not again once read since the slot (by anyone)',
    !sched.dueSecurityKeys(id, NOW, hist, (k) => k === 'app_control_audit', true).includes('app_control_audit')
      && !sched.dueSecurityKeys(id, NOW, { ...hist, app_control_audit: H({ lastCompletedAt: new Date(NOW) }) }, () => false, true).includes('app_control_audit'));
  check('0.303: an open app_control_audit run keeps the computer from going quiet; its absence (no policy) does not',
    sched.securityQuietUntil(id, { ...hist, app_control_audit: H({ open: true }) }, NOW, 3_600_000) === null
      && sched.securityQuietUntil(id, Object.fromEntries(sched.SECURITY_SCAN_KEYS.map((k) => [k, H({ lastCompletedAt: new Date(NOW) })])), NOW, 3_600_000) !== null);
  const dsvc = readFileSync(path.join(here, '..', 'src', 'diagnostics-catalog', 'diagnostics-catalog.service.ts'), 'utf8');
  check('0.303: under a policy means a succeeded windows.applocker.apply or .enforce on that computer; a read a review names is never pruned',
    /actionTarget\.count\(\{ where: \{ endpointId, status: 'SUCCEEDED', job: \{ actionId: \{ in: \['windows\.applocker\.apply', 'windows\.applocker\.enforce'\] \} \} \} \}\)/.test(dsvc)
      && /appControlReview\.findMany\(\{ where: \{ endpointId \}, select: \{ eventsRunId: true \} \}\)/.test(dsvc));
}
const raw = {
  appLockerAvailable: true,
  local: { read: true, collections: [{ type: 'Exe', mode: 'AuditOnly', rules: 4, rem0teRules: 4, rule: 'SECRET' }, { type: 'Driver', mode: 'Enabled', rules: 1 }], error: null },
  effective: { read: true, collections: [{ type: 'Exe', mode: 'Weird', rules: 4 }] },
  appIdService: { read: true, status: 'Running', startType: 'Automatic', path: 'C:\\SECRET' },
  mdm: { read: true, groupings: 0 }, domainGpo: { read: true, domain: 0 },
  events: { read: true, scanned: 3, capped: false, groups: [
    { eventId: 8003, collection: 'exe', filePath: '%OSDRIVE%\\USERS\\ALICE\\DOWNLOADS\\TOOL.EXE', fqbn: 'O=CONTOSO, C=US\\TOOL\\TOOL.EXE\\1.2.3.4', fileHash: 'ab'.repeat(32), count: 3, firstAt: '2026-12-01T00:00:00Z', lastAt: '2026-12-02T00:00:00Z', user: 'S-1-5-21-SECRET' },
    { eventId: 4624, collection: 'EXE', filePath: 'x', count: 1 },
    { eventId: 8004, collection: 'NOPE', filePath: 'C:\\Users\\bob\\a.exe', fqbn: '-', fileHash: 'not-a-hash', count: 1 },
  ] },
};
const san = diag.sanitizeResult('app_control_audit', raw);
check('the sanitiser keeps closed words and drops what is not listed (a Driver collection, a mode, an event id, a collection, a hash)',
  san.local.collections.length === 1 && san.effective.collections[0].mode === null && san.events.groups.length === 2 && san.events.groups[1].collection === null && san.events.groups[1].fileHash === null && san.events.groups[1].fqbn === null);
check('a user\'s folder name never stays in a path; a hash is upper-case 0x…; nothing unlisted survives',
  san.events.groups[0].filePath === '%OSDRIVE%\\USERS\\%USERNAME%\\DOWNLOADS\\TOOL.EXE' && !/bob/i.test(san.events.groups[1].filePath ?? '') && san.events.groups[0].fileHash === `0x${'AB'.repeat(32)}` && !/SECRET/.test(j(san)));
const signed = ws.buildSignedWindowsScript('0.269.0');
const palA = signed.indexOf(`\n${ws.PALETTE_BLOCK_START}`), palB = signed.indexOf('\n# ---- Snapshots (0.33)', palA);
const pal = signed.slice(palA, palB);
check('the collector is inside §86\'s guarded palette block, and the served script passes the guard', palA > 0 && pal.includes('function Get-Rem0tePalAppControl {') && pal.includes('function Get-Rem0tePalAlPolicy(') && ws.assertPaletteBlockSafe(signed) === signed);
const fn = pal.slice(pal.indexOf('function Get-Rem0tePalAlPolicy('), pal.indexOf('# 0.140 (sec.certificates'));
check('it reads only: Get-AppLockerPolicy -Local/-Effective -Xml, Get-Service, Get-ChildItem, Get-ItemProperty, Get-WinEvent; never Set-AppLockerPolicy or a service change',
  /Get-AppLockerPolicy -Local -Xml/.test(fn) && /Get-AppLockerPolicy -Effective -Xml/.test(fn) && !/Set-AppLockerPolicy|Set-Service|Start-Service|sc\.exe|Remove-|New-Item/.test(fn));
check('the three AppLocker logs and exactly the six event ids', /'Microsoft-Windows-AppLocker\/EXE and DLL', @\(8003, 8004\)/.test(fn) && /'Microsoft-Windows-AppLocker\/MSI and Script', @\(8006, 8007\)/.test(fn) && /'Microsoft-Windows-AppLocker\/Packaged app-Execution', @\(8021, 8022\)/.test(fn));
check('a user\'s folder is replaced on the device, and the target user is never read', /USERS\\%USERNAME%/.test(fn) && !/TargetUser|\.UserId|Security\.UserID/.test(fn));
check('the switch calls it once, with no parameters', /'app_control_audit' \{ \$out = Get-Rem0tePalAppControl \}/.test(signed) && /\$diagKeys = @\([^)]*'security_baseline', 'app_control_audit'\)/.test(signed));

// ── Who sets it ─────────────────────────────────────────────────────────────
const T0 = Date.parse('2026-12-01T00:00:00Z'), DAY = 86_400_000;
const pol = (cols) => ({ read: true, collections: cols, error: null });
const counts = (() => { const c = al.composePolicy(['Exe', 'Msi'], [PUB]); return c; })();
const read = (over = {}, at = T0 + 20 * DAY) => ac.auditRead('run1', at, {
  appLockerAvailable: true,
  local: pol([{ type: 'Exe', mode: 'AuditOnly', rules: 4, rem0teRules: 4 }, { type: 'Msi', mode: 'AuditOnly', rules: 3, rem0teRules: 3 }]),
  effective: pol([{ type: 'Exe', mode: 'AuditOnly', rules: 4, rem0teRules: 4 }, { type: 'Msi', mode: 'AuditOnly', rules: 3, rem0teRules: 3 }]),
  appIdService: { read: true, status: 'Running', startType: 'Automatic' }, mdm: { read: true, groupings: 0 }, domainGpo: { read: true, domain: 0 },
  events: { read: true, sinceDays: 30, scanned: 4, capped: false, groups: san.events.groups.slice(0, 1).map((g) => ({ ...g, eventId: 8003, collection: 'EXE' })) },
  ...over,
});
const run = (action, at, enforce = []) => {
  const a = al.composePolicy(['Exe', 'Msi'], [PUB]); const c = al.composePolicy(['Exe', 'Msi'], [PUB], enforce);
  const params = action === 'enforce' ? { collections: ['Exe', 'Msi'], rules: [PUB], enforce, auditedSha256: a.sha256, policySha256: c.sha256, policyBytes: c.bytes } : { collections: ['Exe', 'Msi'], rules: [PUB], policySha256: a.sha256, policyBytes: a.bytes };
  return ac.appliedRun(`${action}${at}`.padEnd(32, '0').slice(0, 32), at, action === 'enforce' ? 'windows.applocker.enforce' : 'windows.applocker.apply', params, { outcome: 'succeeded', observed: { effective: 'true' } });
};
const applied = run('apply', T0);
check('a succeeded, read-back run is a fact; anything less is not', applied && applied.auditedSha256 === counts.sha256 && ac.appliedRun('x', T0, 'windows.applocker.apply', { collections: ['Exe'], rules: [], policySha256: 'f'.repeat(64), policyBytes: 1 }, { outcome: 'succeeded', observed: { effective: 'true' } }) === null && ac.appliedRun('x', T0, 'windows.applocker.apply', applied ? { collections: ['Exe', 'Msi'], rules: [PUB], policySha256: counts.sha256, policyBytes: counts.bytes } : {}, { outcome: 'failed' }) === null);
const mb = (r, last = applied) => ac.deviceState(r, last).managedBy;
check('Rem0te: the local policy is the one its last run applied, nothing else sets it', mb(read()) === 'rem0te');
check('an MDM, a domain GPO, an effective policy that is not the local one, rules someone else wrote',
  mb(read({ mdm: { read: true, groupings: 1 } })) === 'mdm' && mb(read({ domainGpo: { read: true, domain: 2 } })) === 'domain_gpo'
  && mb(read({ effective: pol([{ type: 'Exe', mode: 'Enabled', rules: 9 }]) })) === 'other_manager'
  && mb(read({ local: pol([{ type: 'Exe', mode: 'AuditOnly', rules: 5, rem0teRules: 4 }]), effective: pol([{ type: 'Exe', mode: 'AuditOnly', rules: 5 }]) })) === 'local');
check('Rem0te\'s rules but not as last applied: changed; nothing set: none', mb(read({ local: pol([{ type: 'Exe', mode: 'AuditOnly', rules: 2, rem0teRules: 2 }]), effective: pol([{ type: 'Exe', mode: 'AuditOnly', rules: 2 }]) })) === 'changed' && mb(read({ local: pol([]), effective: pol([]) }), null) === 'none');
check('unknown is never Rem0te\'s: no read, a part unread', mb(null, null) === 'unknown' && mb(read({ mdm: { read: false, groupings: null } })) === 'unknown' && mb(read({ local: { read: false, collections: [], error: 'x' } })) === 'unknown');
check('a read older than Rem0te\'s change: not read since', mb(read({}, T0 - DAY)) === 'not_read_since');
check('the summary: audit, enforced, partly, not configured, unknown',
  ac.deviceState(read(), applied).summary === 'audit' && ac.deviceState(read({ effective: pol([{ type: 'Exe', mode: 'Enabled', rules: 4 }, { type: 'Msi', mode: 'AuditOnly', rules: 3 }]) }), applied).summary === 'partly_enforced'
  && ac.deviceState(read({ effective: pol([]) }), applied).summary === 'not_configured' && ac.deviceState(null, null).summary === 'unknown');

// ── Events ──────────────────────────────────────────────────────────────────
const ev = ac.eventViews(read(), []);
check('an event: would have been blocked, its signer parsed, it can become a publisher or a hash rule', ev.length === 1 && ev[0].kind === 'would_block' && ev[0].publisher === 'O=CONTOSO, C=US' && ev[0].binary === 'TOOL.EXE' && j(ev[0].canBecome) === j(['publisher', 'hash']) && ev[0].coveredBy === null && /^[0-9a-f]{24}$/.test(ev[0].key));
const pr = ac.ruleFromEvent(ev[0], 'publisher'), hr = ac.ruleFromEvent(ev[0], 'hash');
check('the rule an event becomes is a valid closed row: this signer, product and binary from this version up; or exactly this file',
  al.RuleRow.safeParse(pr).success && pr.versionLow === '1.2.3.4' && pr.versionHigh === '*' && pr.action === 'Allow' && al.RuleRow.safeParse(hr).success && hr.hash === `0x${'AB'.repeat(32)}` && hr.fileName === 'TOOL.EXE');
check('once a rule covers it, the event says so', ac.eventViews(read(), [{ id: 'r1', row: pr }])[0].coveredBy === 'r1' && ac.eventViews(read(), [{ id: 'r2', row: hr }])[0].coveredBy === 'r2' && ac.eventViews(read(), [{ id: 'r3', row: { ...pr, versionLow: '2.0.0.0' } }])[0].coveredBy === null);
check('per customer: the same file across devices is one line with the total and the device count',
  (() => { const m = ac.customerEvents([{ endpointId: 'a', events: ev }, { endpointId: 'b', events: ev }]); return m.length === 1 && m[0].count === 6 && m[0].devices === 2; })());
check('contentKey: the same match is the same key whatever the name', ac.contentKey(pr) === ac.contentKey({ ...pr, name: 'other' }) && ac.contentKey(pr) !== ac.contentKey(hr));

// ── Readiness ───────────────────────────────────────────────────────────────
const R = (o) => ac.readiness({ auditedSha256: counts.sha256, auditDays: 14, state: ac.deviceState(o.read === undefined ? read() : o.read, o.last === undefined ? applied : o.last), last: o.last === undefined ? applied : o.last, lastApply: o.lastApply === undefined ? applied : o.lastApply, read: o.read === undefined ? read() : o.read, reviews: o.reviews ?? [], now: o.now ?? T0 + 20 * DAY }).state;
const review = { id: 'v', auditedSha256: counts.sha256, eventsAt: T0 + 20 * DAY, createdAt: T0 + 20 * DAY + 1, reviewedById: 'u', wouldBlock: 3, note: 'ok' };
check('auditing until the audit period has passed', R({ now: T0 + 5 * DAY, read: read({}, T0 + 4 * DAY) }) === 'auditing');
check('after it: the events must be read after the period ended', R({ read: read({}, T0 + 10 * DAY) }) === 'needs_events');
check('then a review must be recorded for this policy, after the period', R({}) === 'needs_review' && R({ reviews: [{ ...review, auditedSha256: 'b'.repeat(64) }] }) === 'needs_review' && R({ reviews: [{ ...review, eventsAt: T0 + 3 * DAY }] }) === 'needs_review');
check('ready only with all of it', R({ reviews: [review] }) === 'ready');
check('not applied, an earlier policy (outdated), managed elsewhere, unknown: never ready',
  R({ read: read({ local: pol([]), effective: pol([]) }), last: null, lastApply: null }) === 'not_applied' && R({ last: null, lastApply: null }) === 'managed_elsewhere' && ac.readiness({ auditedSha256: 'c'.repeat(64), auditDays: 14, state: ac.deviceState(read(), applied), last: applied, lastApply: null, read: read(), reviews: [review], now: T0 + 20 * DAY }).state === 'outdated'
  && R({ read: read({ mdm: { read: true, groupings: 1 } }), reviews: [review] }) === 'managed_elsewhere' && R({ read: read({ mdm: { read: false } }), reviews: [review] }) === 'unknown'
  && ac.readiness({ auditedSha256: null, auditDays: 14, state: ac.deviceState(null, null), last: null, lastApply: null, read: null, reviews: [], now: 0 }).state === 'no_rule_set');
const enforced = run('enforce', T0 + 21 * DAY, ['Exe']);
check('enforced: says so, with the collections; the audit counts from the first apply', ac.readiness({ auditedSha256: counts.sha256, auditDays: 14, state: { ...ac.deviceState(read({}, T0 + 22 * DAY), enforced), managedBy: 'rem0te' }, last: enforced, lastApply: applied, read: read({}, T0 + 22 * DAY), reviews: [review], now: T0 + 22 * DAY }).state === 'enforced');
check('the review is refused before it is due, and enforcement without one (the service asks readiness for exactly these)',
  /ready\.state !== 'needs_review'\) throw new ConflictException\(\{ code: 'REVIEW_NOT_DUE'/.test(svcSrc) && /ready\.state !== 'ready' && ready\.state !== 'enforced'\) throw new ConflictException\(\{ code: 'ENFORCEMENT_NOT_READY'/.test(svcSrc));
check('a request is refused before any plan where the newest read shows another manager', /APPLOCKER_MANAGED_ELSEWHERE/.test(svcSrc) && (svcSrc.match(/this\.refuseManagedElsewhere\(/g) ?? []).length === 2);
check('a blackout holds both', (svcSrc.match(/await this\.assertNoBlackout\(/g) ?? []).length === 3);
check('the review table is append-only', /BEFORE UPDATE ON "AppControlReview"/.test(mig) && /CHECK \("kind" <> 'path' OR "action" = 'Allow'\)/.test(mig));

// ── 0.311 (§315, sec.application-control-inventory-rules): rules proposed from the software inventory ──
{
  const ps = require(path.join(dist, 'endpoint-inventory/program-signers.js'));
  const FQ = 'O=GOOGLE LLC, L=MOUNTAIN VIEW, S=CALIFORNIA, C=US\\GOOGLE CHROME\\CHROME.EXE\\120.0.6099.71';
  const A = `0x${'C1'.repeat(32)}`;
  const raw = [
    { program: 'Google Chrome', file: 'chrome.exe', size: 3_000_000, status: 'Valid', subject: 'CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US', sha256: 'AB'.repeat(32), appLockerPublisher: FQ, authenticodeSha256: A },
    { program: 'Unsigned tool', file: 'tool.exe', size: 4096, status: 'NotSigned', subject: null, sha256: 'CD'.repeat(32), appLockerPublisher: null, authenticodeSha256: `0x${'D2'.repeat(32)}` },
    { program: 'Bad', file: 'evil.dll', status: 'Valid' },
    { program: 'x\u0001y', file: 'x.exe', status: 'Bogus', sha256: 'not-hex', authenticodeSha256: '0xzz', size: 1e12, extra: 'dropped' },
  ];
  const kept = ps.sanitizeProgramSigners(raw);
  check('§315: the sanitiser keeps exactly its fields, .exe files only, each in its charset (status closed, hashes by pattern, size bounded)',
    kept.length === 3 && !kept.some((k) => k.file === 'evil.dll') && j(Object.keys(kept[0])) === j(['program', 'file', 'size', 'status', 'subject', 'sha256', 'appLockerPublisher', 'authenticodeSha256'])
      && kept[2].status === null && kept[2].sha256 === null && kept[2].authenticodeSha256 === null && kept[2].size === null && kept[2].program === 'x y' && !('extra' in kept[2])
      && ps.sanitizeProgramSigners('nope') === undefined && ps.sanitizeProgramSigners(Array.from({ length: 80 }, (_, i) => ({ file: `f${i}.exe` }))).length === 30);
  const props = ac.inventoryProposals([{ endpointId: 'e1', signers: kept }, { endpointId: 'e2', signers: [{ ...kept[0], appLockerPublisher: FQ.replace('120.0.6099.71', '119.0.0.1') }] }], [], ['Exe', 'Msi']);
  const chrome = props.find((p) => p.file === 'chrome.exe');
  const tool = props.find((p) => p.file === 'tool.exe');
  check('§315: a valid signature with AppLocker\'s name becomes a publisher rule from the lowest version seen, across devices; it is a RuleRow',
    chrome?.devices === 2 && chrome.rules.publisher?.versionLow === '119.0.0.1' && chrome.rules.publisher.publisher === 'O=GOOGLE LLC, L=MOUNTAIN VIEW, S=CALIFORNIA, C=US' && al.RuleRow.safeParse(chrome.rules.publisher).success
      && chrome.rules.hash?.hash === A && chrome.rules.hash.fileLength === 3_000_000 && al.RuleRow.safeParse(chrome.rules.hash).success, j(chrome));
  check('§315: an unsigned file is never proposed by publisher, only by its Authenticode hash; no hash read, no hash rule',
    !!tool && !tool.rules.publisher && tool.rules.hash?.hash === `0x${'D2'.repeat(32)}` && !props.find((p) => p.file === 'x.exe')?.rules.hash, j(tool));
  check('§315: nothing is proposed when the rule set does not cover Exe; a covering rule is named',
    ac.inventoryProposals([{ endpointId: 'e1', signers: kept }], [], ['Msi']).length === 0
      && ac.inventoryProposals([{ endpointId: 'e1', signers: kept }], [{ id: 'r1', row: chrome.rules.publisher }], ['Exe']).find((p) => p.file === 'chrome.exe')?.coveredBy === 'r1');
  const signed = ws.buildSignedWindowsScript('0.311.0');
  const blk = signed.slice(signed.indexOf(ws.SIGNERS_BLOCK_START), signed.indexOf(ws.SIGNERS_BLOCK_END));
  check('§315: the served script carries the program-signer block once, inside the inventory, and passes its own guard',
    signed.split(ws.SIGNERS_BLOCK_START).length === 2 && /programSigners = \$signers/.test(signed) && /\$signers = @\(Get-Rem0teProgramSigners \$cands\)/.test(signed) && ws.assertProgramSignersBlockSafe(signed) === signed && blk.length > 1000);
  const refused = (mut) => { try { ws.assertProgramSignersBlockSafe(signed.replace(blk, mut(blk))); return false; } catch { return true; } };
  check('§315: the guard refuses a process, a write, the environment, a new command, a lost bound or an unchecked field',
    refused((b) => b.replace('return $out', "Start-Process 'x'\n    return $out")) && refused((b) => b.replace('return $out', "Set-Content -Path 'x' -Value 1\n    return $out"))
      && refused((b) => b.replace('return $out', '$e = $env:TEMP\n    return $out')) && refused((b) => b.replace('return $out', '& $p\n    return $out'))
      && refused((b) => b.replace('return $out', 'Get-ChildItem -Path C:\\\n    return $out')) && refused((b) => b.replace('-ge 30', '-ge 3000'))
      && refused((b) => b.replace('-gt 104857600', '-gt 1048576000')) && refused((b) => b.replace('-Algorithm SHA256', '-Algorithm MD5'))
      && refused((b) => b.replace('sha256 = $hash', 'sha256 = $sha')) && refused((b) => b.replace("if (-not $under) { continue }", ''))
      && refused((b) => b.replace('return $out', '[IO.File]::ReadAllBytes($p)\n    return $out')));
}

console.log(`unit-app-control: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
