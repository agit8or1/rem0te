// §219. Check the repository's limited Ruff configuration independently of
// the Ruff result file. A per-file table can also be empty or use quoted keys.
export function ruffPolicyOK(toml) {
  if (!/^select = \[[^\]]+\]$/m.test(toml)) return false;
  if (toml.includes('[lint.per-file-ignores]')) return false;
  const blocked = /^(?:ignore|extend-ignore|per-file-ignores|extend-per-file-ignores|unfixable|exclude|extend-exclude)$/;
  for (const line of toml.split(/[\r\n\u2028\u2029]/)) {
    const key = line.trimStart().split('=', 1)[0].split('#', 1)[0].trim();
    const parts = key.replace(/[[\]"']/g, '').split('.');
    if (parts.some((part) => blocked.test(part.trim()))) return false;
  }
  return true;
}
