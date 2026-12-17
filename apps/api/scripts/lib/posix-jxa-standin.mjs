/**
 * macOS's case on Linux, for the verified POSIX install's tests (0.229,
 * sec.posix-install-macos-verifier, docs/security-invariants.md §197).
 *
 * jxaStandin(dir) makes a directory to put first on the bootstrap's PATH:
 *
 *   - `openssl`, a stand-in for macOS's own LibreSSL 3.3: `pkeyutl` fails
 *     (it cannot verify Ed25519), everything else is passed to this host's
 *     real openssl (dgst -sha256 and -sha512 work, as they do in LibreSSL);
 *   - `osascript`, a stand-in for /usr/bin/osascript: it accepts only
 *     `-l JavaScript FILE ARG…` and runs FILE under Node in an empty vm
 *     context (the JavaScript builtins and nothing else, as JavaScript for
 *     Automation has nothing of Node's), calls its run(argv) and prints what
 *     it returns, as osascript prints a script's result.
 *
 * So the bootstrap finds no openssl that verifies Ed25519 and takes its
 * JavaScript verifier, as on a Mac without Homebrew. **This is Node's V8, not
 * osascript's JavaScriptCore: real osascript on a real Mac has not run it.**
 *
 * Variants, to prove the bootstrap refuses a verifier that does not work:
 *   'accept-all'  prints "rem0te-ed25519: valid" whatever it is given;
 *   'error'       exits 1 with a message, as a JavaScriptCore without BigInt would;
 *   'bad-sha512'  the openssl stand-in's dgst -sha512 prints a wrong digest.
 */
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const realOpenssl = () => execFileSync('sh', ['-c', 'command -v openssl'], { encoding: 'utf8' }).trim();

export function jxaStandin(dir, variant = 'good') {
  mkdirSync(dir, { recursive: true });
  const ossl = realOpenssl();
  if (!ossl.startsWith('/')) throw new Error('no openssl on this host');
  const sha512 = variant === 'bad-sha512'
    ? `  dgst) if [ "$2" = -sha512 ]; then printf 'SHA2-512(stdin)= %0128d\\n' 0; exit 0; fi ;;\n`
    : '';
  writeFileSync(path.join(dir, 'openssl'), `#!/bin/sh
# A stand-in for macOS's LibreSSL 3.3: no Ed25519 in pkeyutl.
case "$1" in
  pkeyutl) echo 'pkeyutl: this stand-in, like LibreSSL 3.3, cannot verify Ed25519' >&2; exit 1 ;;
${sha512}esac
exec '${ossl}' "$@"
`);
  const runner = path.join(dir, 'osascript-standin.mjs');
  writeFileSync(runner, `import vm from 'node:vm';
import { readFileSync } from 'node:fs';
const [file, ...argv] = process.argv.slice(2);
const ctx = vm.createContext({});
vm.runInContext(readFileSync(file, 'utf8'), ctx, { filename: file });
const out = vm.runInContext('run', ctx)(argv);
process.stdout.write(String(out) + '\\n');
`);
  const body = {
    good: `exec '${process.execPath}' '${runner}' "$@"`,
    'bad-sha512': `exec '${process.execPath}' '${runner}' "$@"`,
    'accept-all': `echo 'rem0te-ed25519: valid'`,
    error: `echo 'execution error: Error: ReferenceError: BigInt is not defined (-2700)' >&2; exit 1`,
  }[variant];
  if (!body) throw new Error(`unknown variant ${variant}`);
  writeFileSync(path.join(dir, 'osascript'), `#!/bin/sh
# A stand-in for /usr/bin/osascript (${variant}): -l JavaScript FILE ARG...
[ "$1" = -l ] && [ "$2" = JavaScript ] && [ -f "$3" ] || { echo 'osascript stand-in: usage' >&2; exit 2; }
shift 2
${body}
`);
  chmodSync(path.join(dir, 'openssl'), 0o755);
  chmodSync(path.join(dir, 'osascript'), 0o755);
  return dir;
}
