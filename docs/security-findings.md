# Security findings

From 0.120 Rem0te keeps, for every Windows computer, a judgement of each of about thirty security controls: is
User Account Control on, is SMB 1.0 off, is the Windows volume encrypted, does Remote Desktop require Network Level
Authentication. Each is **pass**, **fail**, **unknown** or **not applicable**, with the evidence it was judged on
and when the computer read it. This is phase S1 of the Security & Compliance Center
([design](https://github.com/agit8or1/rem0te/blob/main/docs/security-center-design.md)). From 0.122 the findings
feed the device's **Security Posture Score** ([Security and health scores](security-scores.md)), shown with them on the
device's Security tab. From 0.124 a failing finding can carry an [exception](security-exceptions.md): it keeps its
status and shows *Excepted until <date>*. Baselines come later.

Nothing here changes a computer. The evidence comes from read-only checks the agent already runs
([Diagnostics](diagnostics.md)), and a finding is the server's reading of what came back.

**It has never run on real Windows.** The collector has been run only against simulated Windows commands. Treat
the first findings from a real fleet as new, and expect some values to read *unknown* until they have been seen.

## Where the evidence comes from

The six checks in the Diagnostics tab's Security group:

| Check | Controls it feeds |
|---|---|
| Microsoft Defender (`defender_status`) | Real-time protection, tamper protection, signatures up to date, a recent scan |
| Windows Firewall (`firewall_status`) | The Domain, Private and Public profiles on |
| BitLocker (`bitlocker_status`) | The Windows volume encrypted |
| Secure Boot and TPM (`secure_boot_tpm`) | Secure Boot on, TPM ready |
| Local administrators (`local_admins`) | Few administrators |
| Security settings (`security_baseline`, 0.120) | UAC (three), SMB 1.0 server and client, the NTLM level, Remote Desktop's Network Level Authentication, LSA protection, Credential Guard, virtualization-based security, PowerShell logging (two), AutoRun, the Guest account, anonymous enumeration (two), Defender's attack surface reduction rules, PUA blocking, cloud protection, network protection, Controlled Folder Access and exclusions |

They run once a day on every Windows computer with agent 0.120 or later, at a minute taken from the computer's id,
and whenever someone clicks **Run all security checks**. Either way, the findings are judged the moment the result
arrives. `security_baseline` needs agent 0.120.0; on an older agent the controls it feeds stay unknown.

The Defender exclusions are **counted** on the computer; what they exclude never leaves it. No command line,
executable path, account name or SID is read.

## How a control is judged

Every control is a row in one closed list, `apps/api/src/security-center/controls.ts`: an id (such as
`win.uac.enabled`), a category, a severity, whether it is critical, why it matters, how to fix it, which check and
which value it reads, and a judge.

- **Unknown is never pass.** A value the computer could not read, a check that did not run, an account that was not
  found and a result too large to keep are all *unknown*.
- **Windows defaults are said out loud.** Where a registry value is not set and Microsoft documents what Windows
  does then, the judge uses that and the evidence says *Not set; Windows' default: …*. UAC not set is on; the NTLM
  level not set is NTLMv2 only; AutoRun not set leaves it on for some drives. Where Windows does not say — LSA
  protection on Windows 11, which can be on without the value — not set is *unknown*.
- **Group Policy wins.** Where Group Policy sets a value, the judge uses that value, and the finding says it is
  *managed by Group Policy*. Where an MDM such as Intune sets it, the finding says *managed by an MDM*. That is a
  hint about who to change, not a different verdict.
- **Not applicable** is decided by the device, never guessed: Defender's controls when Defender is not installed,
  Network Level Authentication when Remote Desktop is off.
- **The five older checks are judged as the Diagnostics tab judges them**: Healthy is pass, Warning and Critical are
  fail, Unknown is unknown, Unsupported is not applicable.

## Freshness

A finding is good for **four days** from when the computer read it. After that it reads as **unknown**, whatever it
said, and the console says it is stale. This is worked out every time it is read; nothing has to run for a finding
to go stale. A computer that is off over a weekend is not stale on Monday morning; one that has not reported for a
week is.

## Coverage

For each computer, **coverage** is the controls decided (pass or fail) out of the controls that apply (everything
but *not applicable*). Unknown and stale controls lower coverage; they are never counted as passing. The device's
findings also report the oldest evidence that decided anything, so a picture made of old readings is visible as
one.

## History

Each finding keeps when its status last changed. Every change — including the first time a control is judged — is
one row of history: the control, the old and new status and when. Nothing else is recorded there. A computer moved
to another business, or back into the unassigned pool, leaves its findings and their history behind: they were the
old business's evidence.

Findings are not written to the audit log one by one: a daily check on every computer would bury it. The check run a
person asks for is audited as every diagnostic is.

## Reading them

`GET /api/v1/endpoints/:id/security-findings` returns every control for a Windows computer with its effective
status (stale already turned into unknown), the stored evidence, the fingerprint, who manages it, coverage,
freshness and the last fifty status changes. It needs *View computers* and sees only computers you can see; any
other computer is a 404, exactly as for its diagnostics. There is no write route. To assess now, run the security
checks from the Diagnostics tab.

## Scores

The posture score is built from these findings and never from anything else. Unknown and stale findings count
neither as passing nor as failing, below 50% coverage there is no score, and a failed critical control caps it at 49.
The rules are in [Security and health scores](security-scores.md).

## Who can turn it off

`SECURITY_SWEEP=off` in the API's environment stops the daily checks in that process; Run on the Diagnostics tab
still works, and every finding then goes stale after four days. It is meant for test stacks.
*Admin → Security* flags it when it is set.

## How far this has been tested

| | Real Windows | Simulated | Integration |
|---|---|---|---|
| The `security_baseline` collector | **No** | Parsed by PowerShell's parser; run under pwsh against stub cmdlets in a hardened, a weak and a Server world (`unit-security-findings.mjs`) | — |
| The controls, fingerprint, freshness and schedule | — | Every judge against empty, hostile and stale input; the schedule's spread over 2,000 computers (`unit-security-findings.mjs`) | — |
| Daily scheduling, judging, history, scoping | — | — | Real API and database with a simulated heartbeat (`e2e-security-findings.mjs`) |

`check-security-invariants.mjs` §114 checks the rules on this page, and §50 the widening of what may run with no
requester.
