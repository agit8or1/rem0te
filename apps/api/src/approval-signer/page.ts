/**
 * The approval page (v0.26), rendered by the signer from the plan it will
 * sign — not by the portal. Self-contained: no external scripts, styles,
 * fonts or images, a nonce CSP, and every value HTML-escaped.
 */
import { IGNORE_REMOTE_SESSION_LABEL, REBOOT_UNPROVEN, SIGNED_IN_USER_NOTE, UPDATE_RESTART_WARNING_MINUTES, type Plan } from '../actions/catalog';
import { CLASSIFICATIONS as CLASS_NAME, FEATURE_RELEASES, FEATURE_UPGRADE_UNVALIDATED, describePolicyWindow, expiryMsOf, expiryUntil, nextOccurrences, restartInWords, stagingOf, type PolicyAllow, type PolicyDoc } from '../actions/patch-policy';
import { resultKeyFingerprint } from '../actions/device-result';
import { APPROVALS_REQUIRED } from '../actions/catalog';
import { limitsInWords, remediationTaskInWords, ruleRisk, scopeInWords, triggerInWords, type RemediationDoc } from '../actions/remediation-rule';
import { PHASES, PHASE_WORD, describeWindow } from '../linux-maintenance/schedule';
import type { LinuxScheduleDoc } from '../actions/linux-schedule-doc';
import type { TpPolicyDoc } from '../actions/third-party-policy-doc';
import { RESTART_WINDOW_DELAY_MINUTES, SKIP_GRACE_MINUTES, automationNextOccurrences, offlineInWords, recurrenceInWords, recurrenceKind, taskInWords, type AutomationDoc } from '../actions/automation-policy';

/**
 * 0.63: the Expires row. A signed "never" says so plainly; a date reads as it
 * did; anything else is said to sign nothing (the evaluator refuses it).
 */
function expiresRow(d: { expiresAt?: string; expiry?: string }, then: string): string {
  const ms = expiryMsOf(d);
  if (ms === Infinity) return '<strong>Never</strong> <span class="mut">(it stands until it is revoked or replaced; revoke it in the portal or on this signer to stop it)</span>';
  if (ms === null) return '<strong>Unreadable: nothing is signed under this document. Reject it.</strong>';
  return `${new Date(ms).toUTCString().replace(/[<>&"]/g, '')} <span class="mut">(${then})</span>`;
}
const beforeExpiry = (d: { expiresAt?: string; expiry?: string }) => (expiryMsOf(d) === Infinity ? '' : ' before it expires');

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

interface View {
  jobId: string; status: string; digest: string; plan: Plan;
  /** destructive (0.250, §251): one sentence shown above everything else (windows.agent.remove). */
  action: { title: string; description: string; warnings: string[]; verification: string; doesNotProve: string[]; repeat?: { safe: boolean; why: string }; destructive?: string };
  decisions: { name: string; role: string; decision: string; at: string }[];
  /** windows.script.run (0.34): the content from this signer's allowlist; null when the entry is gone. */
  scriptContent?: string | null;
  /** 0.116: the retries the approvers allow by approving, and the job a retry carries the approval of. */
  retry?: { max: number; withinHours: number } | null;
  retryOf?: string | null;
  /** 0.304: admitted under a signed Linux maintenance schedule, inside this segment. */
  linuxSchedule?: { name: string; digest: string; phase: string; zone: string; segment: { start: string; end: string } } | null;
}

export function renderApprovalPage(v: View, nonce: string): string {
  const p = v.plan;
  const t = p.targets[0];
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  // 0.256 (§258): a headless Linux computer has no RustDesk ID; it is named by its management ID.
  const named = (x: typeof t) => (x.managementId ? `management ID ${esc(x.managementId)}, no remote control` : `RustDesk ID ${esc(x.rustdeskId)}`);
  const computers = p.targets.length === 1
    ? `${esc(t.hostname)} <span class="mut">(${esc(t.deviceClass.toLowerCase())}, ${named(t)})</span>`
    : `<strong>${p.targets.length} computers</strong><ul>${p.targets.map((x) => `<li>${esc(x.hostname)} <span class="mut">(${esc(x.deviceClass.toLowerCase())}, ${named(x)})</span></li>`).join('')}</ul>`;
  const dep = p.display?.deployment;
  const updates = p.display?.updates?.length
    ? `<table class="inner"><tr><th>Update</th><th>Classification</th><th>Severity</th></tr>${p.display.updates.map((u) => `<tr><td>${u.kb ? `<strong>${esc(u.kb)}</strong> ` : ''}${esc(u.title)}<br><code>${esc(u.updateId)} rev ${esc(u.revision)}</code></td><td>${esc(u.className ?? 'unknown')}</td><td>${esc(u.severity ?? '—')}</td></tr>`).join('')}</table><p class="mut">Titles and KBs are as the computers reported them. Each computer installs an update only if Windows Update itself offers it as a security, critical, rollup, ordinary, driver or definition update.</p>`
    : '';
  const restarts = (p.params as { reboot?: unknown }).reboot === 'if_required_in_window'
    ? `<strong>restarting if Windows requires it</strong>, after a fixed ${UPDATE_RESTART_WARNING_MINUTES}-minute warning, only inside the window below, ${(p.params as { ignoreRemoteSession?: unknown }).ignoreRemoteSession === true ? '<strong>even while a technician is connected through RustDesk (their session is dropped)</strong>' : 'never while a technician is connected through RustDesk'}. ${esc(SIGNED_IN_USER_NOTE)} <span class="mut">${esc(REBOOT_UNPROVEN)}</span>`
    : 'never restarting';
  // 0.34: what a software plan installs. The params are what the computer
  // acts on; the name and publisher are the catalog's labels for them.
  const software = (pl: typeof p) => {
    const sw = pl.display!.software!;
    const pr = pl.params as { packageId?: string; version?: string; installerSha256?: string; detection?: unknown };
    return `<strong>${esc(sw.name)}</strong>${sw.publisher ? ` <span class="mut">(${esc(sw.publisher)})</span>` : ''}<br>winget package <code>${esc(pr.packageId ?? '')}</code> version <code>${esc(pr.version ?? '')}</code>, machine-wide`
      + `<br>Installer SHA-256 <code>${esc(pr.installerSha256 ?? '')}</code> — ${sw.hashSource === 'winget_pkgs' ? `read from the winget-pkgs manifest (manifest SHA-256 <code>${esc((sw.manifestSha256 ?? '').slice(0, 16))}…</code>)` : '<strong>typed in by the catalog\'s editor</strong>, not read from a manifest'}`
      + `<br><span class="mut">Each computer hashes the installer winget downloads and installs nothing unless it is exactly this hash. Detection rule: <code>${esc(JSON.stringify(pr.detection ?? null))}</code></span>`;
  };
  const needs = [`${p.policy.approvalsRequired} approver${p.policy.approvalsRequired > 1 ? 's' : ''} (${p.policy.risk} impact)`]
    .concat(p.policy.customerSignoff ? ['customer sign-off from this business'] : []).join(' + ');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve: ${esc(v.action.title)}</title>
<style nonce="${nonce}">${STYLE}table.inner{margin:6px 0} table.inner th{width:auto}
</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>${esc(v.action.title)}</h1>
${v.action.destructive ? `<div class="warn danger" role="alert" data-destructive="1"><strong>Destructive: ${esc(v.action.destructive)}</strong></div>` : ''}
<p>${esc(v.action.description)}</p>
<div class="warn"><strong>Before you approve</strong><ul>${v.action.warnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div>
<table>
${row('Customer', esc(t.businessName))}
${dep ? row('Deployment', `${esc(dep.name)} — <strong>${dep.ring === 0 ? 'canary (ring 0)' : `ring ${esc(dep.ring)}`}</strong> of ${esc(dep.rings)}`) : ''}
${row(p.targets.length === 1 ? 'Computer' : 'Computers', computers)}
${p.script ? scriptRows(p, v.scriptContent ?? null, row) : ''}
${row('Action', p.script ? `<code>${esc(p.action.id)}@${esc(p.action.version)}</code>` : updates || p.action.id === 'windows.update.install' ? `<code>${esc(p.action.id)}@${esc(p.action.version)}</code>, ${restarts}${updates || `<br><code>${esc(JSON.stringify(p.params))}</code>`}` : `<code>${esc(p.action.id)}@${esc(p.action.version)}</code> with <code>${esc(JSON.stringify(p.params))}</code>${p.action.id === 'windows.service.restart' && (p.params as { ignoreRemoteSession?: unknown }).ignoreRemoteSession === true ? '<br><strong>Unlock remote desktop: RustDesk is restarted even while sessions are open. Every RustDesk session on the computer ends, and privacy mode with it.</strong>' : ''}`)}
${p.display?.software ? row('Software', software(p)) : ''}
${p.action.id === 'windows.agent.remove' ? row('RustDesk', (p.params as { rustdesk?: unknown }).rustdesk === 'remove' ? '<strong>Removed too</strong>, with its own uninstaller: remote support through RustDesk ends' : 'Kept as it is (refused on the computer if Managed Secure Access changed its settings)') : ''}
${p.display?.policy ? row('Signed under', `patch policy <strong>${esc(p.display.policy.name)}</strong> <span class="mut">(${esc(p.display.policy.digest.slice(0, 16))}…)</span>, approved once by the people listed below; this signer checked the plan is inside it`) : ''}
${v.linuxSchedule ? row('Maintenance window', `Inside the signed Linux maintenance schedule <strong>${esc(v.linuxSchedule.name)}</strong> <span class="mut">(${esc(v.linuxSchedule.digest.slice(0, 16))}…)</span>: its ${esc(v.linuxSchedule.phase)} window, ${fmt(v.linuxSchedule.segment.start)} → ${fmt(v.linuxSchedule.segment.end)} (${esc(v.linuxSchedule.zone)}). This signer checked the window; the plan still needs your approval.`) : ''}
${row('Requested by', `${esc(p.requestedBy.name)} <span class="mut">via ${esc(p.requestedBy.via)}</span>`)}
${row('Origin', p.origin.kind === 'ai_suggestion' ? `<strong>AI suggestion</strong>${p.origin.ticketRef ? ` from ticket ${esc(p.origin.ticketRef)}` : ''} — nothing runs without your explicit approval` : 'Technician')}
${row('Reason', esc(p.reason))}
${row('May run', `${fmt(p.window.notBefore)} → ${fmt(p.window.notAfter)}`)}
${v.retry ? row('Retries', `<strong data-retry="${esc(v.retry.max)}">If it fails for a passing reason, this signer may retry it up to ${esc(v.retry.max)} time${v.retry.max === 1 ? '' : 's'} on each computer, within ${esc(v.retry.withinHours)} hours of the window above closing, without asking you again.</strong> A passing reason is: it never reached the computer, its window closed first, a technician was connected through RustDesk, or a download failed. Each retry is this exact plan: the same action, parameters, reason and computers, signed with your approval. <span class="mut">${esc(v.action.repeat?.why ?? '')}</span>`) : ''}
${v.retryOf ? row('Retry of', `<code>${esc(v.retryOf)}</code>, signed with that plan's approvals`) : ''}
${row('Needs', esc(needs))}
${row('Afterwards', `${esc(v.action.verification)} It does <em>not</em> show ${v.action.doesNotProve.map(esc).join(', ')}.`)}
${row('Agent build', `<code>${esc(p.artifact.sha256)}</code>`)}
${row('Plan digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>`)}
${row('Decisions', v.decisions.length ? v.decisions.map((d) => `${esc(d.name)} — ${esc(d.decision)} as ${esc(d.role)}, ${fmt(d.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above${v.retry ? ' and to the retries allowed' : ''}, and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option>${p.policy.customerSignoff ? '<option value="customer">customer sign-off</option>' : ''}</select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/${v.jobId}`, 'plan')}</body></html>`;
}

/** What a script-run plan names: the allowlisted version, its hash, the arguments, the timeout and the content. */
function scriptRows(p: Plan, content: string | null, row: (k: string, v: string) => string): string {
  const s = p.script!;
  const params = p.params as { parameters?: Record<string, unknown>; timeoutMinutes?: number };
  const args = Object.entries(params.parameters ?? {});
  const lines = content === null ? '' : content.split(/\r?\n/).map((l, i) => `<span class="mut">${String(i + 1).padStart(4, ' ')}</span>  ${esc(l)}`).join('\n');
  return [
    row('Script', `<strong>${esc(s.name)}</strong> v${esc(s.version)} <span class="mut">(${s.businessId ? 'this business\'s script' : 'global script'}, declared ${esc(s.risk)} risk)</span>`),
    row('Content SHA-256', `<code>${esc(s.contentSha256)}</code><br><span class="mut">On this signer's allowlist (entry ${esc(s.allowlistId)}). Each computer refuses bytes that do not hash to it.</span>`),
    // nosemgrep: javascript.express.security.injection.raw-html-format.raw-html-format -- every value is passed through esc() (0.187)
    row('Arguments', args.length ? `<ul>${args.map(([k, v]) => `<li><code>-${esc(k)}</code> = <code>${esc(JSON.stringify(v))}</code></li>`).join('')}</ul><span class="mut">Checked against the declared parameters here and on each computer; passed as data, never as command text.</span>` : '<span class="mut">none</span>'),
    row('Timeout', `${esc(params.timeoutMinutes)} minute${params.timeoutMinutes === 1 ? '' : 's'}, then everything the script started is stopped`),
    row('Wrote the script', `${s.contributors.length} person(s) <span class="mut">— none of them can approve this run</span>`),
    content === null ? row('The script', '<strong>This signer no longer holds this script\'s content.</strong> Do not approve.')
      : `<tr><td colspan="2"><details open><summary>The script (${esc(s.contentBytes)} bytes)</summary><pre data-script>${lines}</pre></details></td></tr>`,
  ].join('\n');
}

/** The passkey decision script, shared by the plan and policy pages. `base` is built from a validated hex id. */
function decideScript(nonce: string, base: string, noun: string): string {
  return `<script nonce="${nonce}">
(function(){
  var base=${JSON.stringify(base)};
  var b64u=function(buf){var s='',a=new Uint8Array(buf);for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'')};
  var fromB64u=function(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a.buffer};
  var msg=function(t,ok){var m=document.getElementById('msg');m.textContent=t;m.className=ok?'ok':''};
  function post(p,body){return fetch(base+p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}).then(function(r){return r.json().then(function(j){if(!r.ok)throw new Error(j.message||j.error);return j})})}
  function decide(decision){
    var role=document.getElementById('role').value;
    post('/challenge',{decision:decision,role:role}).then(function(c){
      return navigator.credentials.get({publicKey:{challenge:fromB64u(c.options.challenge),rpId:c.options.rpId,timeout:c.options.timeout,userVerification:'required',allowCredentials:[]}}).then(function(cred){
        var r=cred.response;
        return post('/decide',{challengeId:c.challengeId,assertion:{id:cred.id,rawId:b64u(cred.rawId),type:cred.type,clientExtensionResults:{},response:{clientDataJSON:b64u(r.clientDataJSON),authenticatorData:b64u(r.authenticatorData),signature:b64u(r.signature),userHandle:r.userHandle?b64u(r.userHandle):undefined}}});
      });
    }).then(function(v){msg('Recorded. Status: '+v.status.replace(/_/g,' ').toLowerCase()+'.',true);setTimeout(function(){location.reload()},1500)}).catch(function(e){msg('Not recorded: '+e.message)});
  }
  var a=document.getElementById('approve'),r=document.getElementById('reject');
  if(a)a.addEventListener('click',function(){decide('approve')});
  if(r)r.addEventListener('click',function(){if(confirm(${JSON.stringify(`Reject this ${noun}? It cannot then be approved.`)}))decide('reject')});
})();
</script>`;
}

const STYLE = `
:root{--bg:#fff;--fg:#111;--mut:#555;--bd:#ddd;--warn:#7a4b00;--warnbg:#fff4dc;--ok:#0a6b2e}
@media(prefers-color-scheme:dark){:root{--bg:#121212;--fg:#eee;--mut:#aaa;--bd:#333;--warn:#ffd28a;--warnbg:#3a2a08;--ok:#6fdc97}}
body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;padding:16px;max-width:760px;margin-inline:auto}
h1{font-size:20px;margin:0 0 4px} .mut{color:var(--mut)} table{border-collapse:collapse;width:100%;margin:12px 0}
th,td{text-align:left;vertical-align:top;padding:6px 8px;border-top:1px solid var(--bd)} th{width:34%;color:var(--mut);font-weight:500}
.warn{background:var(--warnbg);color:var(--warn);border-radius:6px;padding:10px 12px;margin:12px 0} .warn li{margin:4px 0} .warn.danger{border:2px solid var(--warn);font-size:16px}
code{font-size:12px;word-break:break-all} ul{margin:4px 0;padding-left:20px} button{font:inherit;padding:8px 14px;border-radius:6px;border:1px solid var(--bd);background:var(--bg);color:var(--fg);cursor:pointer;margin-right:8px}
button.primary{background:var(--fg);color:var(--bg)} #msg{margin-top:12px} .ok{color:var(--ok)} select{font:inherit;padding:6px}
pre{overflow:auto;font-size:12px;line-height:1.45;white-space:pre}
`;


interface PolicyView {
  policyId: string; status: string; digest: string; doc: PolicyDoc;
  decisions: { name: string; role: string; decision: string; at: string }[];
  revokedAt: string | null; revokeReason: string | null; signedPlans: number;
  /** v0.34, by endpoint id: 'none', 'first_sight', 'changed' or 'pinned <iso>'. */
  keyStatus?: Record<string, string>;
}

/** The approval page for a patch policy (0.32). Approving it is approving every plan inside it, so it says so first. */
export function renderPolicyApprovalPage(v: PolicyView, nonce: string): string {
  const d = v.doc;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const key = (c: PolicyDoc['rings'][number][number]) => {
    if (!c.resultKey) return stagingOf(d) === 'none' ? ' <span class="mut">— no result key</span>' : ' <span class="mut">— no result key (its results cannot open a later ring)</span>';
    const st = v.keyStatus?.[c.endpointId] ?? '';
    const note = st === 'changed' ? ' <strong>— NOT the key pinned for this computer: plans under this policy will be refused</strong>'
      : st === 'first_sight' ? ' <span class="mut">— first time this signer sees it: compare with <code>rem0te-agent.exe status</code> on the computer</span>'
        : st.startsWith('pinned ') ? ` <span class="mut">— pinned ${esc(new Date(st.slice(7)).toUTCString())}</span>` : '';
    return ` <span class="mut">result key</span> <code>${esc(resultKeyFingerprint(c.resultKey))}</code>${note}`;
  };
  const pc = (c: PolicyDoc['rings'][number][number]) => `${esc(c.hostname)} <span class="mut">(RustDesk ID ${esc(c.rustdeskId)})</span>${key(c)}`;
  // 0.62: all at once (staging none) has no canary and no gate; anything this signer does not know is said so (and signs nothing).
  const staging = stagingOf(d);
  const allAtOnce = staging === 'none';
  // 0.245 (§242): a feature upgrade document says so first, and what it installs is the target release.
  const fu = d.featureUpgrade ?? null;
  const al = d.allow as PolicyAllow;
  const rings = d.rings.map((r, i) => `<li><strong>${i === 0 && staging === 'canary' ? 'Ring 0 — canary' : `Ring ${i}`}</strong>: ${r.map(pc).join(', ')}</li>`).join('');
  // 0.53: a weekly window reads as it always did; a monthly one says which day of each month, and both list the next openings.
  const w = d.window;
  const when = 'days' in w
    ? `${esc(w.days.map((x) => x[0].toUpperCase() + x.slice(1)).join(', '))}, ${esc(w.start)}–${esc(w.end)}`
    : `<strong>monthly</strong>: ${esc(describePolicyWindow(w).replace(` ${w.timezone}`, ''))}`;
  const local = (t: Date) => new Intl.DateTimeFormat('en-GB', { timeZone: w.timezone, weekday: 'short', year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(t);
  const openings = nextOccurrences(new Date(), w, 3, expiryUntil(d));
  const next = openings.length
    ? `<br><span class="mut">Next openings${beforeExpiry(d)}: ${openings.map((o) => esc(`${local(o.start)} → ${local(o.end)}`)).join('; ')}</span>`
    : '<br><strong>It never opens before the policy expires.</strong>';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve ${fu ? 'feature upgrade' : 'patch'} policy: ${esc(d.name)}</title>
<style nonce="${nonce}">${STYLE}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>${fu ? 'Feature upgrade policy' : 'Patch policy'}: ${esc(d.name)}</h1>
${fu ? `<div class="warn"><strong>A feature upgrade, to ${esc(FEATURE_RELEASES[fu.release]?.name ?? fu.release)}.</strong> ${esc(FEATURE_UPGRADE_UNVALIDATED)} This signer refuses every plan under this policy, whatever the portal sends; approving it records your approval of the computers, the target and the window, and nothing more. A later version that can run a feature upgrade needs a new policy and a new approval.</div>` : ''}
<p>Approve this once, and the approval signer signs each ring of Windows updates for these computers by itself, inside the window below, until the policy is revoked${beforeExpiry(d) ? ' or expires' : ''}. It does not ask you again for each ring.</p>
<div class="warn"><strong>Before you approve</strong><ul>
${allAtOnce
    ? '<li><strong>All at once:</strong> there is no canary. Every computer below installs in the same window, ring by ring only because one plan names at most 25 computers, and no ring waits for another\'s results. Your approval stands in for yours on every plan signed under this policy. The signer refuses any plan outside it: another computer, another class of update, a KB excluded here, outside the window, or after expiry.</li>'
    : staging === 'canary'
      ? '<li>Your approval stands in for yours on every ring plan signed under this policy. The signer refuses any plan outside it: another computer, another class of update, a KB excluded here, outside the window, after expiry, a ring out of order, or a later ring before the canary has confirmed every update took effect.</li>'
      : '<li><strong>This policy names a staging this signer does not know. Nothing is signed under it; reject it.</strong></li>'}
<li>Installing updates changes computers. An update can break a driver or an application, and some cannot be uninstalled.</li>
${d.reboot === 'if_required_in_window'
    ? `<li>Computers restart. After installing, a computer Windows says needs a restart shows a fixed warning and restarts ${UPDATE_RESTART_WARNING_MINUTES} minutes later, closing programs still open without saving. It does not restart while a RustDesk session is open (or when it cannot tell), or after the window ends; then it stays "restart required" until someone restarts it${allAtOnce ? '' : ', and the next ring waits for that'}. ${esc(REBOOT_UNPROVEN)}</li>`
    : d.restart ? '' : `<li>Computers are never restarted. An update that needs a restart is reported as "restart required" until someone restarts it${allAtOnce ? '' : ', and the next ring waits for that'}.</li>`}
${d.restart
    ? `<li>Computers restart in the restart window (0.54): ${esc(restartInWords(d))}. The signer signs one restart plan per computer per window (two retries), only inside that window, each with the fixed ${UPDATE_RESTART_WARNING_MINUTES}-minute warning${d.restart.rule === 'if_required' ? ', and the computer itself restarts only if Windows still says a restart is required' : ' — a maintenance restart, whether or not one is required'}. ${esc(REBOOT_UNPROVEN)}</li>`
    : ''}
<li>${esc(SIGNED_IN_USER_NOTE)}</li>
${d.ignoreRemoteSession ? `<li><strong>RustDesk-session exception:</strong> ${esc(IGNORE_REMOTE_SESSION_LABEL)}. This policy's restarts go ahead even while a technician is connected; the fixed warning still shows.</li>` : ''}
${allAtOnce ? '' : '<li>Each computer signs its own results with its result key, shown below. Approving binds that key to the computer: the signer opens a later ring only on results that key signed, so a portal cannot forge a canary success. A key shown as "first time" is trusted because you approve it here; to be sure it is the computer\'s, compare its fingerprint with <code>rem0te-agent.exe status</code> on that computer.</li>'}
</ul></div>
<table>
${row('Customer', esc(d.businessName))}
${row('Computers', `<ul>${rings}</ul><span class="mut">Bound to each computer's enrolled identity and result key. A re-enrolled computer is not covered.</span>`)}
${fu ? row('Upgrades to', `<strong>${esc(FEATURE_RELEASES[fu.release]?.name ?? fu.release)}</strong> (build ${esc(FEATURE_RELEASES[fu.release]?.build ?? '?')})<br><span class="mut">The Upgrades classification only. Nothing is installed under this policy in this version.</span>`) : row('Installs', esc(d.allow.classifications.map((c) => CLASS_NAME[c] ?? c).join(', ')) + (al.severities ? ` — severity ${esc(al.severities.join(', '))} only` : '') + '<br><span class="mut">Only updates Windows Update itself offers each computer. Drivers and definition updates only if listed above. Never feature upgrades, feature or service packs, tools, optional updates, or anything needing a licence or (drivers excepted) someone at the keyboard.</span>')}
${fu ? '' : row('Never installs', al.excludeKbs ? esc(al.excludeKbs.join(', ')) : '<span class="mut">no KBs excluded</span>')}
${row('Window', `${when} <strong>${esc(w.timezone)}</strong> local time${next}`)}
${allAtOnce
    ? row('Staging', '<strong>All at once</strong> — no canary, no soak; every ring installs in the same window')
    : row('Between rings', `soak ${esc(d.soakHours)} h; at most ${esc(d.failureThreshold)} failed computer(s) per ring before the deployment pauses itself`)}
${row('Restarts', `${esc(restartInWords(d))}${d.reboot === 'if_required_in_window' || d.restart ? `, after a ${UPDATE_RESTART_WARNING_MINUTES}-minute warning${d.ignoreRemoteSession ? '' : ', never while a technician is connected through RustDesk'}` : ''}`)}
${row('Proposed by', `${esc(d.createdBy.name)} <span class="mut">(cannot approve it)</span>`)}
${row('Reason', esc(d.reason))}
${row('Expires', expiresRow(d, 'then approved again'))}
${row('Needs', '2 approvers, other than the person who proposed it, plus customer sign-off where this business requires it')}
${row('Policy digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Plans signed under it', esc(v.signedPlans))}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)} as ${esc(x.role)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option><option value="customer">customer sign-off</option></select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/policy/${v.policyId}`, 'policy')}</body></html>`;
}

interface ScriptView {
  id: string; status: string; contentSha256: string; definitionSha256: string;
  proposal: {
    name: string; version: number; description: string; businessId: string | null; businessName: string | null; risk: string; content?: string;
    parameters: { name: string; type: string; required: boolean; description?: string; charset?: string; maxLength?: number; min?: number; max?: number; choices?: string[] }[];
    contributors: { userId: string; name: string }[]; reviewedBy: { name: string; at: string }; proposedBy: { name: string };
  };
  decisions: { name: string; role: string; decision: string; at: string }[];
  revokedAt: string | null; revokeReason: string | null;
}

/**
 * The approval page for adding a script to this signer's allowlist (0.34).
 * It shows the content itself, as this process holds it, and the SHA-256
 * this process computed from it — not anything the portal said about it.
 */
export function renderScriptApprovalPage(v: ScriptView, nonce: string): string {
  const p = v.proposal;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const param = (x: ScriptView['proposal']['parameters'][number]) => `<li><code>-${esc(x.name)}</code> ${esc(x.type)}${x.type === 'string' ? `, ${esc(x.charset)} up to ${esc(x.maxLength)}` : x.type === 'integer' ? `, ${esc(x.min)} to ${esc(x.max)}` : x.type === 'choice' ? `: ${esc((x.choices ?? []).join(', '))}` : ''}${x.required ? ', required' : ''}${x.description ? ` — ${esc(x.description)}` : ''}</li>`;
  const lines = (p.content ?? '').split(/\r?\n/).map((l, i) => `<span class="ln">${i + 1}</span>${esc(l) || ' '}`).join('\n');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Allow script: ${esc(p.name)} v${esc(p.version)}</title>
<style nonce="${nonce}">${STYLE}pre{border:1px solid var(--bd);border-radius:6px;padding:8px;max-height:70vh}
.ln{display:inline-block;width:3em;color:var(--mut);user-select:none}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Allow script: ${esc(p.name)} <span class="mut">v${esc(p.version)}</span></h1>
<p>Approving adds this exact content to the approval signer's allowlist. Only then can anyone ask to run it, and every run still needs its own two approvals here. Nothing runs when you approve this.</p>
<div class="warn"><strong>Before you approve</strong><ul>
<li>Read the script below. It runs as SYSTEM with full PowerShell on any computer a run names: it can do anything an administrator can. The library review and its static checks are pattern matches and another person's opinion; they do not make it safe.</li>
<li>The SHA-256 below was computed by this signer from the content shown. The agent refuses any bytes that do not hash to it.</li>
<li>Once added it stays until it is revoked, and revocation is permanent: this content can never be added again.</li>
</ul></div>
<table>
${row('Business', p.businessId ? esc(p.businessName ?? p.businessId) : '<strong>Global</strong> — any business\'s computers')}
${row('Description', esc(p.description))}
${row('Declared risk', esc(p.risk))}
${row('Parameters', p.parameters.length ? `<ul>${p.parameters.map(param).join('')}</ul><span class="mut">Arguments are checked against these on the portal, here and on the computer, and passed as data, never as command text.</span>` : '<span class="mut">none</span>')}
${row('Written by', `${p.contributors.map((c) => esc(c.name)).join(', ')} <span class="mut">(none of them can approve this, or a run of it)</span>`)}
${row('Library review', `approved by ${esc(p.reviewedBy.name)}, ${fmt(p.reviewedBy.at)}`)}
${row('Proposed by', `${esc(p.proposedBy.name)} <span class="mut">(cannot approve it)</span>`)}
${row('Content SHA-256', `<code>${esc(v.contentSha256)}</code>`)}
${row('Definition SHA-256', `<code>${esc(v.definitionSha256)}</code>`)}
${row('Needs', '2 approvers for this business (or for every business, for a global script), other than whoever wrote or proposed it')}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
<h2>The script</h2>
<pre data-script>${lines}</pre>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the definition hash above, which binds the content hash.</p>
<input type="hidden" id="role" value="approver">
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/script/${v.id}`, 'script')}</body></html>`;
}

interface ReviewView {
  id: string; status: string; contentSha256: string; versionId: string; expiresAt: string;
  request: { name: string; version: number; description: string; businessId: string | null; businessName: string | null; risk: string; content?: string; contributors: { userId: string; name: string }[]; reviewer: { userId: string; name: string } };
  attested: { name: string; at: string; credential: string } | null;
}

/**
 * The reviewer's page (0.213, §208): the library version as this process
 * holds it and the SHA-256 it computed, and one button that signs the
 * reviewer's approval with their passkey. It adds nothing to the allowlist.
 */
export function renderReviewAttestationPage(v: ReviewView, nonce: string): string {
  const q = v.request;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const lines = (q.content ?? '').split(/\r?\n/).map((l, i) => `<span class="ln">${i + 1}</span>${esc(l) || ' '}`).join('\n');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign your review: ${esc(q.name)} v${esc(q.version)}</title>
<style nonce="${nonce}">${STYLE}pre{border:1px solid var(--bd);border-radius:6px;padding:8px;max-height:70vh}
.ln{display:inline-block;width:3em;color:var(--mut);user-select:none}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Sign your review: ${esc(q.name)} <span class="mut">v${esc(q.version)}</span></h1>
<p>${esc(q.reviewer.name)}, you are reviewing this ${esc(q.risk)}-risk script for the library as the second person. Your passkey signs your approval of exactly the content below. The approval signer checks that signature again before it adds the script to its allowlist; without it, in direct mode, it never does.</p>
<div class="warn"><strong>Before you sign</strong><ul>
<li>Read the script below, here. It runs as SYSTEM with full PowerShell on any computer a run names.</li>
<li>The SHA-256 below was computed by this signer from the content shown. Your signature covers it and this version only: any edit is a new version that needs its own review.</li>
<li>Signing here does not add the script to the allowlist and runs nothing. Finish the review in the portal afterwards.</li>
</ul></div>
<table>
${row('Business', q.businessId ? esc(q.businessName ?? q.businessId) : '<strong>Global</strong> — any business\'s computers')}
${row('Description', esc(q.description))}
${row('Declared risk', esc(q.risk))}
${row('Written by', `${q.contributors.map((c) => esc(c.name)).join(', ')} <span class="mut">(none of them can sign this)</span>`)}
${row('Reviewer', `${esc(q.reviewer.name)} <span class="mut">(only this person's enrolled passkey is accepted)</span>`)}
${row('Content SHA-256', `<code>${esc(v.contentSha256)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.attested ? ` — signed by ${esc(v.attested.name)}, ${fmt(v.attested.at)} (passkey ${esc(v.attested.credential)})` : ` — until ${fmt(v.expiresAt)}`}`)}
</table>
<h2>The script</h2>
<pre data-script>${lines}</pre>
${v.status === 'AWAITING_ATTESTATION' ? `
<p>Signing asks for your passkey. Your approval is bound to the content hash above, this version and this request.</p>
<input type="hidden" id="role" value="approver">
<p><button class="primary" id="approve">Approve with passkey</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/attest/script/${v.id}`, 'review')}</body></html>`;
}

interface AutomationView {
  policyId: string; status: string; digest: string; doc: AutomationDoc;
  decisions: { name: string; role: string; decision: string; at: string }[];
  revokedAt: string | null; revokeReason: string | null; signedPlans: number;
  /** For a script task: the content from this signer's allowlist; null when the entry is gone. */
  scriptContent: string | null;
}

/**
 * The approval page for an automation policy (0.58). Approving it is
 * approving every occurrence's plan, so it says so first, and it says what
 * the signer cannot check: a device group's membership is the portal's.
 */
export function renderAutomationApprovalPage(v: AutomationView, nonce: string): string {
  const d = v.doc;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const tz = (d.recurrence as { timezone: string }).timezone;
  const local = (t: Date) => new Intl.DateTimeFormat('en-GB', { timeZone: tz, weekday: 'short', year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(t);
  const openings = recurrenceKind(d.recurrence) ? automationNextOccurrences(new Date(), d.recurrence, 3, expiryUntil(d)) : [];
  const next = openings.length
    ? `<br><span class="mut">Next runs${beforeExpiry(d)}: ${openings.map((o) => esc(`${local(o.start)} → ${local(o.end)}`)).join('; ')}</span>`
    : '<br><strong>It never runs before the policy expires.</strong>';
  const t = d.task;
  // 0.60: a restart window has its own page wording.
  if (t.kind === 'restart') return renderRestartWindowPage(v, nonce, next);
  const targets = d.targets.kind === 'computers'
    ? `<ul>${d.targets.computers.map((c) => `<li>${esc(c.hostname)} <span class="mut">(${c.managementId ? `management ID ${esc(c.managementId)}` : `RustDesk ID ${esc(c.rustdeskId)}`})</span></li>`).join('')}</ul><span class="mut">Bound to each computer's enrolled identity. A re-enrolled computer is not covered.</span>`
    : d.targets.kind === 'group'
      ? `the device group <strong>${esc(d.targets.groupName)}</strong>, at most ${esc(d.targets.maxTargets)} computer(s) per run<br><strong>This signer cannot see the group.</strong> <span class="mut">The portal works out its members at each run; the signer checks only that each one belongs to ${esc(d.businessName)} and that there are no more than ${esc(d.targets.maxTargets)}. Name the computers instead if that matters.</span>`
      : '<strong>an unrecognised target (nothing is signed under it)</strong>';
  // 0.311 (§316): a Proxmox VE discovery schedule: read only, never direct, two approvers.
  const what = t.kind === 'pve_discover'
    ? `${esc(taskInWords(t))}<br><span class="mut">The only Linux worker action a standing schedule may sign. Each run reads the node and its cluster and changes nothing; this schedule always needs two approvers, also for a customer in direct mode. Revoke it to stop every later run.</span>`
    : t.kind === 'script' && t.script.targetOs === 'linux'
    // 0.315.2 (§326): a Linux script schedule: POSIX sh as root, no arguments, one computer, never direct.
    ? `${esc(taskInWords(t))}<br><span class="mut">A POSIX sh script run as root on one Linux computer through its management worker, its bytes on <code>/bin/sh -s</code>, with no arguments. Allowlist entry <code>${esc(t.script.allowlistId)}</code>, content SHA-256 <code>${esc(t.script.contentSha256)}</code>. This schedule always needs two approvers, also for a customer in direct mode. Removing the script from the allowlist or revoking this schedule stops every later run.</span>`
      + (v.scriptContent === null ? '<br><strong>The allowlist entry is not on this signer: nothing can be signed.</strong>' : `<details><summary>The script (${esc(t.script.contentBytes)} bytes)</summary><pre>${esc(v.scriptContent)}</pre></details>`)
    : t.kind === 'script'
    ? `${esc(taskInWords(t))}<br><span class="mut">Library script, allowlist entry <code>${esc(t.script.allowlistId)}</code>, content SHA-256 <code>${esc(t.script.contentSha256)}</code>. Removing it from the allowlist stops every later run.</span>`
      + (v.scriptContent === null ? '<br><strong>The allowlist entry is not on this signer: nothing can be signed.</strong>' : `<details><summary>The script (${esc(t.script.contentBytes)} bytes)</summary><pre>${esc(v.scriptContent)}</pre></details>`)
    : `${esc(taskInWords(t))}<br><span class="mut">Catalog entry <code>${esc(t.display.entryId)}</code> revision ${esc(t.display.entryRevision)}, installer SHA-256 <code>${esc(t.params.installerSha256)}</code> (${esc(t.display.hashSource === 'winget_pkgs' ? 'from winget-pkgs' : 'pasted by an administrator')}). Archiving the entry stops every later install.</span>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve automation: ${esc(d.name)}</title>
<style nonce="${nonce}">${STYLE}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Automation: ${esc(d.name)}</h1>
<p>Approve this once, and the approval signer signs a plan for each run below by itself, on the schedule below, until the policy is revoked${beforeExpiry(d) ? ' or expires' : ''}. It does not ask you again for each run.</p>
<div class="warn"><strong>Before you approve</strong><ul>
<li>Your approval stands in for yours on every plan signed under this policy. The signer refuses any plan outside it: another script, version, argument or package, another computer, outside the schedule, after expiry, a run while the previous one is still open, or more than ${esc(d.maxRunsPerOccurrence)} plan(s) in one run.</li>
<li>${t.kind === 'script' ? 'A script runs as SYSTEM and can change anything on the computer.' : 'Installing or removing software changes computers, and can break an application that depends on it.'} It does this every time the schedule opens, with nobody watching.</li>
<li>A containment pause, a revocation here, or removing the ${t.kind === 'script' ? 'script from the allowlist' : 'package from the catalog'} stops every later run. Pausing it in the portal stops the portal asking.</li>
</ul></div>
<table>
${row('Customer', esc(d.businessName))}
${row('Does', what)}
${row('On', targets)}
${row('Schedule', `${esc(recurrenceInWords(d.recurrence))}${next}`)}
${row('Offline computers', `${esc(offlineInWords(d.offline))}<br><span class="mut">This is each plan's signed expiry; a computer refuses a plan after it.${d.offline.mode === 'skip_if_offline' ? ` Plans are valid for ${SKIP_GRACE_MINUTES} minutes.` : ''}</span>`)}
${row('Per run', `at most ${esc(d.maxRunsPerOccurrence)} plan(s) — ${d.maxRunsPerOccurrence > 1 ? 'later ones only for computers the earlier ones missed' : 'one, never retried'}; never two at once`)}
${row('Proposed by', `${esc(d.createdBy.name)} <span class="mut">(cannot approve it${t.kind === 'script' ? ', nor can anyone who wrote the script' : ''})</span>`)}
${row('Reason', esc(d.reason))}
${d.supersedes ? row('Replaces', `<code>${esc(d.supersedes)}</code> <span class="mut">(a new revision is approved again; nothing is widened in place)</span>`) : ''}
${row('Expires', expiresRow(d, 'then approved again'))}
${row('Needs', '2 approvers, other than the person who proposed it, plus customer sign-off where this business requires it')}
${row('Policy digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Plans signed under it', esc(v.signedPlans))}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)} as ${esc(x.role)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option><option value="customer">customer sign-off</option></select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/automation/${v.policyId}`, 'automation policy')}</body></html>`;
}

/**
 * 0.60: the approval page of a restart window (an automation policy whose
 * task is `restart`). Says what restarts, where, when, and what the signer
 * can and cannot check about which computers it covers.
 */
function renderRestartWindowPage(v: AutomationView, nonce: string, next: string): string {
  const d = v.doc;
  const t = d.task as Extract<AutomationDoc['task'], { kind: 'restart' }>;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const on = d.targets.kind === 'computers'
    ? `<ul>${d.targets.computers.map((c) => `<li>${esc(c.hostname)} <span class="mut">(RustDesk ID ${esc(c.rustdeskId)})</span></li>`).join('')}</ul><span class="mut">Bound to the computer's enrolled identity. A re-enrolled computer is not covered.</span>`
    : d.targets.kind === 'business'
      ? `every computer of <strong>${esc(d.businessName)}</strong> that this window governs<br><strong>This signer cannot see which computers that is.</strong> <span class="mut">A computer, or a device group it is in, may have its own restart window or be set to no automatic restarts; the portal works that out at each window. The signer checks only that each restarted computer belongs to ${esc(d.businessName)}.</span>`
      : d.targets.kind === 'group_members'
        ? `every member of the device group <strong>${esc(d.targets.groupName)}</strong> that this window governs<br><strong>This signer cannot see the group.</strong> <span class="mut">The portal works out its members at each window; the signer checks only that each restarted computer belongs to ${esc(d.businessName)}.</span>`
        : '<strong>an unrecognised target (nothing is signed under it)</strong>';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve restart window: ${esc(d.name)}</title>
<style nonce="${nonce}">${STYLE}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Restart window: ${esc(d.name)}</h1>
<p>Approve this once, and the approval signer signs a restart plan for each computer below by itself, inside the window below, until it is revoked${beforeExpiry(d) ? ' or expires' : ''}. It does not ask you again for each restart.</p>
<div class="warn"><strong>Before you approve</strong><ul>
<li>Computers restart with nobody watching. Each one shows a fixed warning and restarts ${esc(RESTART_WINDOW_DELAY_MINUTES)} minutes later, closing programs still open without saving. ${esc(SIGNED_IN_USER_NOTE)}</li>
<li>${t.rule === 'if_required' ? 'Only a computer Windows says needs a restart is planned, and the computer checks again itself when the plan arrives: if no restart is pending it does nothing.' : '<strong>Every computer restarts once in each window, whether or not Windows asks for it</strong> (a maintenance restart).'}</li>
<li>${t.ignoreRemoteSession === true ? '<strong>It restarts even while a technician is connected through RustDesk: their session is dropped.</strong> ' + esc(IGNORE_REMOTE_SESSION_LABEL) + '.' : 'It never restarts while a technician is connected through RustDesk (or when the computer cannot tell); it is tried again later in the window, and in the next window.'}</li>
<li>The signer refuses any restart plan outside this: another computer${d.targets.kind === 'computers' ? '' : ' of another business'}, another warning or rule, outside the window, a second plan for a computer while its first is open, or more than ${esc(d.maxRunsPerOccurrence)} plan(s) for one computer in one window.</li>
<li>A containment pause, a revocation here, or removing the window in the portal stops every later restart. ${esc(REBOOT_UNPROVEN)}</li>
</ul></div>
<table>
${row('Customer', esc(d.businessName))}
${row('Does', esc(taskInWords(t)))}
${row('On', on)}
${row('Window', `${esc(recurrenceInWords(d.recurrence))}${next}<br><span class="mut">A plan is picked up by its computer at most ${esc(RESTART_WINDOW_DELAY_MINUTES)} minutes before the window closes, so the restart itself falls inside it.</span>`)}
${row('Tries', `at most ${esc(d.maxRunsPerOccurrence)} restart plan(s) per computer per window, 15 minutes apart; then the next window`)}
${row('Set by', `${esc(d.createdBy.name)} <span class="mut">(cannot approve it)</span>`)}
${row('Reason', esc(d.reason))}
${d.supersedes ? row('Replaces', `<code>${esc(d.supersedes)}</code> <span class="mut">(a change is approved again; nothing is widened in place)</span>`) : ''}
${row('Expires', expiresRow(d, 'then approved again: the portal offers Renew'))}
${row('Needs', '2 approvers, other than the person who set it, plus customer sign-off where this business requires it')}
${row('Policy digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Restart plans signed under it (last 8 days)', esc(v.signedPlans))}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)} as ${esc(x.role)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option><option value="customer">customer sign-off</option></select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/automation/${v.policyId}`, 'restart window')}</body></html>`;
}

/**
 * The approver's enrolment page (0.220, §215): a passkey created here is
 * bound to this signer's RP ID, so it can sign on this signer's pages
 * whatever the portal's RP ID is. It shows nothing about the invite until
 * the operator's code is proven, and the passkey reaches the roster only
 * when the operator confirms the fingerprint this page shows.
 */
export function renderEnrolPage(v: { id: string; status: string; rpId: string }, nonce: string): string {
  const open = v.status === 'OPEN';
  const closed: Record<string, string> = {
    REGISTERED: 'A passkey has already been created with this invite. If that was not you, tell the operator now: they must not confirm it.',
    CONFIRMED: 'This invite has been used and confirmed.',
    CANCELLED: 'The operator cancelled this invite.',
    LOCKED: 'Too many wrong codes were entered: this invite is locked. Ask the operator for a new one.',
    EXPIRED: 'This invite has expired. Ask the operator for a new one.',
  };
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Create your approval passkey</title>
<style nonce="${nonce}">${STYLE}input{font:inherit;padding:6px 8px;border:1px solid var(--bd);border-radius:6px;background:var(--bg);color:var(--fg);width:16em;letter-spacing:.05em}
.fp{font:600 22px/1.3 ui-monospace,monospace;letter-spacing:.06em}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Create your approval passkey</h1>
<p>Your operator invited you to approve actions. The passkey you create here belongs to this approval signer (<code>${esc(v.rpId)}</code>), not to the portal's sign-in, and it is used only on these approval pages.</p>
${open ? `<div class="warn"><strong>Before you start</strong><ul>
<li>Use the code your operator gave you directly (in person, by phone or in a message they sent you). Nobody else should have it.</li>
<li>When the passkey is created, this page shows a fingerprint. <strong>Read it to the operator yourself.</strong> You can approve nothing until they confirm it.</li>
</ul></div>
<p><label for="code">Enrolment code</label><br><input id="code" autocomplete="one-time-code" spellcheck="false" autocapitalize="characters" placeholder="XXXXX-XXXXX-XXXXX-XXXXX"></p>
<p id="who" class="mut"></p>
<p><button class="primary" id="create">Create passkey</button></p>` : `<p><strong>${esc(closed[v.status] ?? 'This invite cannot be used.')}</strong></p>`}
<div id="msg" role="status"></div>
${open ? `<script nonce="${nonce}">
(function(){
  var base=${JSON.stringify(`/enrol/${v.id}`)};
  var b64u=function(buf){var s='',a=new Uint8Array(buf);for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'')};
  var fromB64u=function(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);return a.buffer};
  var msg=function(t,ok){var m=document.getElementById('msg');m.textContent=t;m.className=ok?'ok':''};
  function post(p,body){return fetch(base+p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}).then(function(r){return r.json().then(function(j){if(!r.ok)throw new Error(j.message||j.error);return j})})}
  document.getElementById('create').addEventListener('click',function(){
    var code=document.getElementById('code').value;
    post('/options',{code:code}).then(function(c){
      var o=c.options,who=c.invite;
      document.getElementById('who').textContent='For '+who.name+': approver for '+(who.approve.length?who.approve.join(', '):'nothing')+'; customer sign-off for '+(who.customer.length?who.customer.join(', '):'nothing')+'.';
      return navigator.credentials.create({publicKey:{challenge:fromB64u(o.challenge),rp:o.rp,user:{id:fromB64u(o.user.id),name:o.user.name,displayName:o.user.displayName},pubKeyCredParams:o.pubKeyCredParams,timeout:o.timeout,attestation:o.attestation,authenticatorSelection:o.authenticatorSelection}}).then(function(cred){
        var r=cred.response,tr=r.getTransports?r.getTransports():[];
        return post('/register',{code:code,challengeId:c.challengeId,credential:{id:cred.id,rawId:b64u(cred.rawId),type:cred.type,clientExtensionResults:{},response:{clientDataJSON:b64u(r.clientDataJSON),attestationObject:b64u(r.attestationObject),transports:tr}}});
      });
    }).then(function(v){
      document.getElementById('create').disabled=true;
      msg('Passkey created for '+v.name+'. Read this fingerprint to your operator yourself: '+v.fingerprint+'. You can approve nothing until they confirm it.',true);
    }).catch(function(e){msg('Not created: '+e.message)});
  });
})();
</script>` : ''}</body></html>`;
}

interface RemediationView {
  ruleId: string; status: string; digest: string; doc: RemediationDoc;
  decisions: { name: string; role: string; decision: string; at: string }[];
  revokedAt: string | null; revokeReason: string | null; signedPlans: number;
  /** For a script task: the content from this signer's allowlist; null when the entry is gone. */
  scriptContent: string | null;
}

/**
 * 0.266 (§269): the approval page for an automatic remediation rule.
 * Approving it is approving every remediation plan the rule allows, so it
 * says so first, and it says what the signer cannot check: whether the
 * alert is real, and a site's or group's membership.
 */
export function renderRemediationApprovalPage(v: RemediationView, nonce: string): string {
  const d = v.doc;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const t = d.task;
  const risk = ruleRisk(d);
  const need = APPROVALS_REQUIRED[risk];
  const what = t.kind === 'script'
    ? `${esc(remediationTaskInWords(t))}<br><span class="mut">Library script, allowlist entry <code>${esc(t.script.allowlistId)}</code>, content SHA-256 <code>${esc(t.script.contentSha256)}</code>. Removing it from the allowlist stops every later run.</span>`
      + (v.scriptContent === null ? '<br><strong>The allowlist entry is not on this signer: nothing can be signed.</strong>' : `<details><summary>The script (${esc(t.script.contentBytes)} bytes)</summary><pre>${esc(v.scriptContent)}</pre></details>`)
    : esc(remediationTaskInWords(t));
  const on = d.scope.kind === 'computers'
    ? `<ul>${d.scope.computers.map((c) => `<li>${esc(c.hostname)} <span class="mut">(RustDesk ID ${esc(c.rustdeskId)})</span></li>`).join('')}</ul><span class="mut">Bound to each computer's enrolled identity. A re-enrolled computer is not covered.</span>${d.workstationsOnly ? ' Workstations only.' : ''}`
    : `${esc(scopeInWords(d.scope, d.businessName, d.workstationsOnly))}${d.scope.kind === 'site' || d.scope.kind === 'group' ? '<br><strong>This signer cannot see sites or groups.</strong> <span class="mut">The portal decides membership; name the computers instead if that matters.</span>' : ''}`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve automatic remediation: ${esc(d.name)}</title>
<style nonce="${nonce}">${STYLE}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Automatic remediation: ${esc(d.name)}</h1>
<p>Approve this once, and whenever the alert below is open on a computer the rule covers, the approval signer signs a plan for the action below by itself, within the limits below, until the rule is revoked or expires. It does not ask you again for each attempt.</p>
<div class="warn"><strong>Before you approve</strong><ul>
<li>Your approval stands in for yours on every remediation plan signed under this rule. The signer refuses any plan outside it: another action, parameter or script version, another customer or computer, a computer that is not a workstation on a workstation-only rule, an alert that does not match the trigger, or more attempts than the limits allow. It counts those from its own records, not the portal's.</li>
<li><strong>The signer cannot tell whether the alert is real.</strong> The portal names it. A compromised portal could ask for this action on a computer of ${esc(d.businessName)} at the rate below, and nothing more.</li>
<li>${t.kind === 'script' ? 'A script runs as SYSTEM and can change anything on the computer.' : 'Starting or restarting a service interrupts whatever depends on it.'} It runs with nobody watching. The portal counts an attempt as working only if the monitor clears afterwards.</li>
<li>A containment pause, a pause here, or a revocation stops every later attempt.</li>
</ul></div>
<table>
${row('Customer', esc(d.businessName))}
${row('When', esc(triggerInWords(d.trigger)))}
${row('Does', what)}
${row('On', on)}
${row('Limits', esc(limitsInWords(d.limits, d.verifyMinutes)))}
${row('Proposed by', `${esc(d.createdBy.name)} <span class="mut">(cannot approve it${t.kind === 'script' ? ', nor can anyone who wrote the script' : ''})</span>`)}
${row('Reason', esc(d.reason))}
${row('Expires', `${fmt(d.expiresAt)} <span class="mut">(then approved again)</span>`)}
${row('Needs', `${need} approver${need === 1 ? '' : 's'} (${esc(risk)} risk), other than the person who proposed it, plus customer sign-off where this business requires it`)}
${row('Rule digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Plans signed under it', esc(v.signedPlans))}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)} as ${esc(x.role)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option><option value="customer">customer sign-off</option></select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/remediation/${v.ruleId}`, 'remediation rule')}</body></html>`;
}

/** 0.304 (pm.linux-schedule-signer-window): a Linux maintenance schedule, approved once so this signer knows its windows. */
export interface LinuxScheduleView {
  scheduleId: string; status: string; digest: string; doc: LinuxScheduleDoc;
  decisions: { name: string; role: string; decision: string; at: string }[];
  revokedAt: string | null; revokeReason: string | null; plans: number;
}

export function renderLinuxScheduleApprovalPage(v: LinuxScheduleView, nonce: string): string {
  const d = v.doc;
  const s = d.schedule;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const windows = PHASES.map((p) => `${esc(PHASE_WORD[p])}: ${esc(describeWindow(s[p]))}`).join('<br>');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve Linux maintenance schedule: ${esc(d.name)}</title>
<style nonce="${nonce}">${STYLE}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Linux maintenance schedule: ${esc(d.name)}</h1>
<p>Approve this once, and this signer refuses any plan the portal asks for under this schedule whose validity is not wholly inside the matching window below. It does not approve those plans: each one still needs its own approvers (none only where the business is in direct mode).</p>
<div class="warn"><strong>Before you approve</strong><ul>
<li>The windows bound <em>when</em> scheduled scans, downloads, installs and reboots may run. Any further hold the portal sets on top is the portal's alone.</li>
<li>A plan the portal asks for outside the schedule (a person's own request, or a scan when a computer comes back) is an ordinary plan, not covered by this approval.</li>
<li>A change to the schedule or its time zones is a new document, approved again. Until then the portal labels its plans as held by the portal only.</li>
</ul></div>
<table>
${row('Customer', esc(d.businessName))}
${row('Windows', windows)}
${row('Excluded weekdays', s.excludedWeekdays.length ? `${esc(s.excludedWeekdays.join(', '))} <span class="mut">(no install or reboot)</span>` : '<span class="mut">none</span>')}
${row('Time zones', `${d.zones.map(esc).join(', ')}${s.timezone ? '' : ' <span class="mut">(the customer\'s and its sites\'; each computer\'s schedule is read in its own)</span>'}`)}
${row('Portal policy', `<code>${esc(d.policyId)}</code>, revision ${esc(d.revision)}`)}
${row('Proposed by', `${esc(d.createdBy.name)} <span class="mut">(cannot approve it)</span>`)}
${row('Reason', esc(d.reason))}
${row('Needs', `${APPROVALS_REQUIRED.high} approvers, other than the person who proposed it, plus customer sign-off where this business requires it`)}
${row('Schedule digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Plans admitted under it', esc(v.plans))}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)} as ${esc(x.role)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option><option value="customer">customer sign-off</option></select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/linux-schedule/${v.scheduleId}`, 'maintenance schedule')}</body></html>`;
}

/** 0.317 (§328): what the approval page of a curated third-party update policy reads. */
export interface ThirdPartyView {
  policyId: string; status: string; digest: string; doc: TpPolicyDoc;
  decisions: { name: string; role: string; decision: string; at: string }[];
  revokedAt: string | null; revokeReason: string | null; signedPlans: number;
}

export function renderThirdPartyApprovalPage(v: ThirdPartyView, nonce: string): string {
  const d = v.doc;
  const row = (k: string, val: string) => `<tr><th>${esc(k)}</th><td>${val}</td></tr>`;
  const fmt = (iso: string) => `${esc(new Date(iso).toUTCString())}`;
  const rings = d.rings.map((r, i) => `Ring ${i}: ${r.map((c) => esc(c.hostname)).join(', ')}${i > 0 && d.ringDays ? ` <span class="mut">(${esc(i * d.ringDays)} more day${i * d.ringDays === 1 ? '' : 's'})</span>` : ''}`).join('<br>');
  const apps = d.apps.map((a) => `<code>${esc(a.id)}</code> <span class="mut">— ${a.afterDays ? `${esc(a.afterDays)} day${a.afterDays === 1 ? '' : 's'} after this signer first sees a version` : 'as soon as this signer sees a version'}</span>`).join('<br>');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve third-party update policy: ${esc(d.name)}</title>
<style nonce="${nonce}">${STYLE}</style></head><body>
<p class="mut">Rem0te approval — this page is served by the approval signer, not the portal.</p>
<h1>Third-party update policy: ${esc(d.name)}</h1>
<p>Approve this once, and this signer itself signs each update of the applications below on the devices below, inside the window and ring order below, with your approvals as the plan's. Nobody is asked again for those plans. Everything else still waits for its approvers.</p>
<div class="warn"><strong>Before you approve</strong><ul>
<li>The version and installer SHA-256 of every update come from the curated version feed the release owner signs into the update repository, which this signer verifies itself from its own pinned root. The portal cannot choose them: a plan naming any other version, hash, detection rule or manifest is refused.</li>
<li>With no verified feed, or an expired one, nothing is signed under this policy, and the portal's requests wait for approvers as before.</li>
<li>Each device refuses an update older than the version it already has, and reports it as refused.</li>
<li>Installers can close running copies of the program. These updates never restart a computer.</li>
<li>A change to the applications, devices, days or window is a new document, approved again; the portal revokes this one when it proposes the change.</li>
</ul></div>
<table>
${row('Customer', esc(d.businessName))}
${row('Applications', apps)}
${row('Rings', rings)}
${row('Window', esc(describePolicyWindow(d.window)))}
${row('Expires', esc(expiryMsOf(d) === Infinity ? 'never (until revoked)' : d.expiresAt ?? 'unreadable (treated as expired)'))}
${row('Portal revision', esc(d.revision))}
${row('Proposed by', `${esc(d.createdBy.name)} <span class="mut">(cannot approve it)</span>`)}
${row('Reason', esc(d.reason))}
${row('Needs', `${APPROVALS_REQUIRED.high} approvers, other than the person who proposed it, plus customer sign-off where this business requires it`)}
${row('Policy digest', `<code>${esc(v.digest)}</code>`)}
${row('Status', `<strong id="status">${esc(v.status.replace(/_/g, ' ').toLowerCase())}</strong>${v.revokedAt ? ` — revoked ${fmt(v.revokedAt)}: ${esc(v.revokeReason ?? '')}` : ''}`)}
${row('Plans signed under it', esc(v.signedPlans))}
${row('Decisions', v.decisions.length ? v.decisions.map((x) => `${esc(x.name)} — ${esc(x.decision)} as ${esc(x.role)}, ${fmt(x.at)}`).join('<br>') : '<span class="mut">none yet</span>')}
</table>
${v.status === 'AWAITING_APPROVAL' ? `
<p>Deciding asks for your passkey. Your decision is bound to the digest above and to nothing else.</p>
<label>Decide as <select id="role"><option value="approver">approver</option><option value="customer">customer sign-off</option></select></label>
<p><button class="primary" id="approve">Approve with passkey</button><button id="reject">Reject</button></p>` : ''}
<div id="msg" role="status"></div>
${decideScript(nonce, `/approve/third-party/${v.policyId}`, 'third-party policy')}</body></html>`;
}
