# Installation health

**Security & Compliance → Installation health** (0.319, unreleased) reads this installation's own configuration: accounts and
MFA, standing access, API keys, secrets, unsafe switches, database TLS, the version, and what Rem0te cannot see.
It is apart from device findings and scores, changes nothing, sends nothing anywhere, and certifies nothing.

| Who | Sees |
|---|---|
| Platform Admin | The installation, with Server security's host details, or one customer |
| Business Owner | Their own customer only |
| Anyone else, technicians and API keys included | Nothing |

**Platform Admins hold platform-wide power** in every customer.

Each check shows severity, scope, masked observed state, time, why, steps, verification, rollback and recheck.
**Unknown** means Rem0te cannot observe it; **Not applicable** means it does not apply. Neither counts as passing.
Readings are cached 60 seconds; **Recheck** reads again.

An exception needs a reason, an owner and an expiry of 1–365 days, keeps the check's real status, and is never
edited. Three checks are never exceptable. The printable report and the JSON export are redacted and audited.
