/**
 * Static checks a reviewer sees before approving a script version.
 *
 * WARNINGS, never a verdict. These are line patterns: they catch the obvious
 * and point a reviewer at the lines worth reading. Obfuscated code passes
 * them, and a script with no findings is not thereby safe. Nothing is
 * blocked by a finding; a person decides. Pure (no Nest, no Prisma) so the
 * unit test can run it. 0.216: a danger finding anywhere in the content also
 * makes the version need an independent review (definition.ts reviewReason,
 * 'high_risk_patterns'), and the approval signer runs the same rules itself.
 */

// 0.216 (§211, sec.script-risk-relabel-signer): the rules moved to
// actions/script-run.ts, unchanged, so the approval signer runs exactly these
// over a proposal's bytes (classifyContentRisk). One copy: the reviewer's
// warnings and the signer's classification cannot drift apart.
import { CHECKER_VERSION, HIDDEN_CHARS, RULES, type Finding, type Rule, type Severity } from '../actions/script-run';
export { CHECKER_VERSION, RULES, type Finding, type Rule, type Severity };
const HIDDEN = HIDDEN_CHARS;

const MAX_FINDINGS = 200;
const excerptOf = (line: string) => {
  const t = line.trim().replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g, (c) => `<U+${c.charCodeAt(0).toString(16).toUpperCase()}>`);
  return t.length > 160 ? `${t.slice(0, 157)}...` : t;
};

/** Every finding, line by line, in rule order per line. Capped at MAX_FINDINGS. */
export function staticCheck(content: string, declaredRisk?: string): { checkerVersion: number; findings: Finding[]; truncated: boolean } {
  const findings: Finding[] = [];
  let truncated = false;
  const lines = content.split(/\r?\n/);
  outer: for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const ruleHits = RULES.filter((r) => r.pattern.test(line));
    // A forced restart is also a restart; report the stronger one only.
    const hits = ruleHits.some((r) => r.id === 'forced_restart') ? ruleHits.filter((r) => r.id !== 'restart') : ruleHits;
    for (const r of hits) {
      if (findings.length >= MAX_FINDINGS) { truncated = true; break outer; }
      findings.push({ rule: r.id, severity: r.severity, title: r.title, why: r.why, line: i + 1, excerpt: excerptOf(line) });
    }
    if (HIDDEN.test(line)) {
      if (findings.length >= MAX_FINDINGS) { truncated = true; break; }
      findings.push({ rule: 'hidden_unicode', severity: 'danger', title: 'Hidden or direction-changing characters',
        why: 'Bidirectional overrides and zero-width characters make the text you read differ from the code that runs.', line: i + 1, excerpt: excerptOf(line) });
    }
  }
  if (declaredRisk === 'low' && findings.some((f) => f.severity === 'danger')) {
    findings.push({ rule: 'risk_understated', severity: 'caution', title: 'Declared risk is low',
      why: 'The author declared this script low risk, but it has danger findings. Check the declared risk before approving.', line: 0, excerpt: '' });
  }
  return { checkerVersion: CHECKER_VERSION, findings, truncated };
}
