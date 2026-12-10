/**
 * GitHub Actions audit (0.187, §177): the rules every workflow under
 * .github/workflows is held to. Pure: text in, problems out. Used by
 * check-security-invariants.mjs (§177) and scripts/unit-security-scans.mjs.
 *
 * - Every `uses:` of an action outside this repository is pinned to a full
 *   40-hex commit SHA, with the version it stands for in a comment
 *   (`owner/repo@<sha> # v1.2.3`). A docker action is pinned by digest.
 * - Every workflow declares top-level `permissions:`; jobs widen it only
 *   where they need to.
 * - No `${{ github.event.* }}` (and no `github.head_ref`) is interpolated
 *   into a `run:` script: it goes through `env:` and is quoted as a
 *   variable, so a crafted branch name or title cannot become shell.
 * - No `pull_request_target` or `workflow_run` trigger: both run with the
 *   base repository's token on input from a fork.
 */

export const SHA_PIN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.\/-]+@[0-9a-f]{40}\s+#\s*v?\d[\w.-]*\s*$/;
export const DOCKER_PIN = /^docker:\/\/[^@\s]+@sha256:[0-9a-f]{64}(\s+#.*)?$/;
const UNTRUSTED_IN_RUN = /\$\{\{\s*[^}]*\b(github\.event\.|github\.head_ref\b)/;

/** Each `uses:` value (with its trailing comment) in a workflow, with its line. */
export function usesOf(text) {
  const out = [];
  text.split('\n').forEach((line, i) => {
    const m = /^\s*(?:-\s+)?uses:\s*(.+?)\s*$/.exec(line);
    if (m) out.push({ line: i + 1, value: m[1].replace(/^(['"])(.*)\1(\s+#.*)?$/, '$2$3') });
  });
  return out;
}

/** Each `run:` script in a workflow: the single line, or the indented block after `run: |`. */
export function runScripts(text) {
  const lines = text.split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:-\s+)?run:\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    const indent = m[1].length;
    const head = m[2].trim();
    if (head && !/^[|>][-+]?\s*(#.*)?$/.test(head)) { out.push({ line: i + 1, body: head }); continue; }
    const body = [];
    let j = i + 1;
    for (; j < lines.length; j++) {
      const l = lines[j];
      if (l.trim() === '') { body.push(l); continue; }
      if (l.match(/^\s*/)[0].length <= indent) break;
      body.push(l);
    }
    out.push({ line: i + 1, body: body.join('\n') });
    i = j - 1;
  }
  return out;
}

/** The problems in one workflow file, as strings. */
export function auditWorkflow(text, name = 'workflow') {
  const problems = [];
  for (const u of usesOf(text)) {
    const v = u.value;
    if (v.startsWith('./')) continue;
    if (v.startsWith('docker://')) {
      if (!DOCKER_PIN.test(v)) problems.push(`${name}:${u.line}: docker action not pinned by digest: ${v}`);
      continue;
    }
    if (!SHA_PIN.test(v)) problems.push(`${name}:${u.line}: action not pinned to a 40-hex SHA with its version in a comment: ${v}`);
  }
  if (!/^permissions:/m.test(text)) problems.push(`${name}: no top-level permissions:`);
  for (const r of runScripts(text)) {
    if (UNTRUSTED_IN_RUN.test(r.body)) problems.push(`${name}:${r.line}: github.event / head_ref interpolated into run: (pass it through env:)`);
  }
  const on = /^on:\s*([\s\S]*?)^(?=\S)/m.exec(`${text}\n_:`)?.[1] ?? '';
  if (/\bpull_request_target\b/.test(on)) problems.push(`${name}: pull_request_target trigger`);
  if (/\bworkflow_run\b/.test(on)) problems.push(`${name}: workflow_run trigger`);
  return problems;
}
