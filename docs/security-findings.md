# Security findings

From 0.120 Rem0te keeps, for every Windows computer, a judgement of each of about thirty security controls: is
User Account Control on, is SMB 1.0 off, is the Windows volume encrypted, does Remote Desktop require Network Level
Authentication. Each is **pass**, **fail**, **unknown** or **not applicable**, with the evidence it was judged on
and when the computer read it. This is phase S1 of the Security & Compliance Center
([design](https://github.com/agit8or1/rem0te/blob/main/docs/security-center-design.md)). From 0.122 the findings
feed the device's **Security Posture Score** ([Security and health scores](security-scores.md)), shown with them on the
device's Security tab. From 0.124 a failing finding can carry an [exception](security-exceptions.md): it keeps its
status and shows *Excepted until <date>*. From 0.126 macOS and Linux computers have findings too, from the
read-only agents' inventory ([below](#macos-and-linux-0126)). Baselines come later.

Nothing here changes a computer. The evidence comes from read-only checks the agent already runs
([Diagnostics](diagnostics.md)), and a finding is the server's reading of what came back.

**It has never run on real Windows.** The collector has been run only against simulated Windows commands. Treat
the first findings from a real fleet as new, and expect some values to read *unknown* until they have been seen.
**The macOS and Linux checks have never run on a real Mac or a real Linux host** either: only against stub
commands and a scratch filesystem.

## Where the evidence comes from

The six checks in the Diagnostics tab's Security group:

| Check | Controls it feeds |
|---|---|
| Microsoft Defender (`defender_status`) | Real-time protection, tamper protection, signatures up to date, a recent scan; from 0.254 also the antivirus, antispyware and firewall products Windows Security Center lists ([below](#third-party-antivirus-windows-security-center-0254)) |
| Windows Firewall (`firewall_status`) | The Domain, Private and Public profiles on |
| BitLocker (`bitlocker_status`) | The Windows volume encrypted |
| Secure Boot and TPM (`secure_boot_tpm`) | Secure Boot on, TPM ready |
| Local administrators (`local_admins`) | Few administrators |
| Security settings (`security_baseline`, 0.120) | UAC (three), SMB 1.0 server and client, the NTLM level, Remote Desktop's Network Level Authentication, LSA protection, Credential Guard, virtualization-based security, PowerShell logging (two), AutoRun, the Guest account, anonymous enumeration (two), Defender's attack surface reduction rules, PUA blocking, cloud protection, network protection, Controlled Folder Access and exclusions; from 0.140 the machine's certificates ([below](#machine-certificates-0140)); from 0.243 device control, reported only: removable-storage policy and application control ([Security policies](security-policies.md#device-control-removable-storage-and-application-control-0243)) |

They run once a day on every Windows computer with agent 0.120 or later, at a minute taken from the computer's id,
and whenever someone clicks **Run all security checks**. Either way, the findings are judged the moment the result
arrives. `security_baseline` needs agent 0.120.0; on an older agent the controls it feeds stay unknown.

The Defender exclusions are **counted** on the computer; what they exclude never leaves it. No command line,
executable path, account name or SID is read.

## Third-party antivirus: Windows Security Center (0.254)

Before 0.254 a device protected by another vendor's antivirus, with Defender off or passive, could be judged as if
Defender were its only protection: **Antivirus real-time protection** failed with *Off*, Defender's old signatures
failed **Antivirus signatures up to date**, and its tamper protection and scans were judged too. The list of
products Windows Security Center keeps was read only when Defender answered, and only its antivirus entries.

From 0.254 the Microsoft Defender check reads, whether or not Defender answers, the products Windows Security Center
lists (`root/SecurityCenter2`: `AntiVirusProduct`, `AntiSpywareProduct`, `FirewallProduct`), each by its display
name and the state it reports (`productState`). Nothing else is read: no path, no vendor console, no vendor API.

- **Another antivirus protecting.** When Defender's real-time protection is not on and a third-party product reports
  itself on, real-time protection passes, naming that product. Its signatures pass when it reports them up to date
  and fail, naming it, when it reports them out of date. Security Center reports no scan time, so **A recent
  antivirus scan** is *unknown* for it, never a pass. **Defender tamper protection** is *not applicable* when Defender
  is off for another product, and still judged when Defender is passive (Defender for Endpoint).
- **Nothing protecting.** Defender off and a third-party product registered but reporting off, a state Rem0te does
  not recognise, or no state at all: real-time protection fails, naming each product and what it reported.
- The finding names the product it was judged on (*Read from &lt;product&gt; (Windows Security Center)*), on the
  device's Security tab and in the Center's findings list.
- **Windows Server has no Security Center.** There the list is *not available on this edition*, never "none
  installed". From 0.302 (below) the check reads instead whether the Windows service of a short, closed list of
  antivirus products is running.

**The decoding is unofficial.** Microsoft does not document how `productState` is encoded; its documented Security
Center API (`IWscProduct`) uses different values. Rem0te reads bits 12–15 as the scanner (1 on, 0 off), bits 8–11
as Microsoft's own product (1) or another vendor's (0), and bits 0–7 as the signatures (0x00 up to date, 0x10 out of
date), the reading community sources agree on. Any other value is shown as *not recognised* and never counted as
on. Security Center holds each product's own word: a product removed without cleaning up can stay listed, and an
administrator can register one that is not there.

The device's Security tab shows the lists in the **Antivirus registered with Windows** card.

**Third-party antivirus on Windows Server (0.302).** Where Security Center is not available, the Microsoft Defender
check reads the status of these Windows services, and nothing else of them: `CSFalconService` (CrowdStrike Falcon),
`SentinelAgent` (SentinelOne), `SepMasterService` (Symantec Endpoint Protection), `ekrn` (ESET),
`EPSecurityService` (Bitdefender Endpoint Security), `ntrtscan` (Trend Micro Apex One), `ds_agent` (Trend Micro Deep
Security), `SAVService` (Sophos Anti-Virus), `SEDService` (Sophos Endpoint Defense), `mfemms` (Trellix / McAfee
Endpoint Security), `WRSVC` (Webroot SecureAnywhere), `MBAMService` (Malwarebytes), `CylanceSvc` (Cylance PROTECT),
`CbDefense` (Carbon Black Cloud) and `cyserver` (Palo Alto Networks Cortex XDR). When Defender is removed or its
real-time protection is off and one of them is running, real-time protection passes, naming the product and its
service; stopped, it fails, naming it. **Its limits:** a running service is the product's process, not proof that it
protects. Whether its real-time protection is on and its signatures are current is not read, so **Antivirus
signatures up to date** and **A recent antivirus scan** are *unknown* for it, never a pass. A product not on the list
is not seen, a service of the same name from something else would be taken for it, and the names were taken from
the vendors' public documentation and have not been checked on a real server running each product.

**Third-party firewalls (0.302).** From 0.302 the Windows Firewall check reads Security Center's `FirewallProduct`
list too, with the same unofficial decoding. A firewall profile that is off passes when another firewall reports
itself on, naming it (*Windows Firewall's Public profile is off; Contoso Firewall reports itself on*); it still fails
when the other firewall reports off, a state Rem0te does not recognise, or no state, naming each. Security Center
does not say which networks a firewall covers, so one product reporting on passes all three profiles. A profile that
is on is still judged on Windows Firewall's own settings, and a stopped Windows Firewall service is *not judged*
rather than failed while another firewall reports on. Windows Firewall's own entry, if listed, is not counted.
Results from an agent before 0.302 carry no list and are judged as before; on Windows Server (no Security Center)
the profiles are judged on Windows Firewall alone. This is reporting from
Windows, not an EDR integration: Rem0te does not connect to CrowdStrike, SentinelOne, Sophos or any other vendor's
console, and it is not a replacement for an EDR, MDR or dedicated security platform.

**Tested on synthetic results only**: unit fixtures and the agent's PowerShell against stub cmdlets
(`unit-security-av-products.mjs`), and through a real API and database (`e2e-security-av-products.mjs`). It has not
run on a real Windows computer with a third-party antivirus.

## Machine certificates (0.140)

From 0.140 `security_baseline` also reads the computer's own certificates and feeds three controls, in the
*configuration* category:

| Control | Severity | Passes when | Fails when |
|---|---|---|---|
| `win.certs.expiring` | medium | No current certificate expires within 30 days | One expires within 30 days of the reading |
| `win.certs.expired` | low | No current certificate has expired | One has expired and was not renewed |
| `win.certs.untrusted` | medium | Every current certificate traces by name to a root the computer trusts | One is self-signed, or ends at a root the computer does not trust |

**What is read.** Four LocalMachine stores, each by its fixed path, never a signed-in user's: Personal (`My`), whose
certificates are judged, and Trusted Root, Third-Party Root and Intermediate, read only to trace issuers. For each
Personal certificate the agent sends its thumbprint, its expiry, its issuer, whether a private key is attached (a
flag: the key is never opened or exported), how its issuer chain ends, and whether a later certificate with the same
subject and issuer replaces it. At most fifty are sent, the untrusted first and then by expiry, with the count of all
of them. **The subject never leaves the computer**: it is compared there to find renewals and self-signed
certificates, and a self-signed certificate's issuer, which is its subject, is not sent either. Of the trust stores
only the counts leave.

**How it is judged.** An expiry is judged against the time the store was read, never the server's clock. A
certificate replaced by a renewal is not counted, and an expired certificate is the expired control's, not the
trust control's. Unknown is never pass:

- an agent before 0.140 sends no certificates, and all three are *unknown* ("the agent is older than 0.140");
- a store that could not be read is *unknown*; if only the trust stores could not be read, trust is unknown and the
  expiry controls are still decided;
- more than fifty certificates: a failure among the fifty still fails, but nothing passes on a cut list;
- an expiry that could not be read is unknown;
- an issuer the computer does not have (`issuer_not_found`), or a chain longer than eight, is *unknown*, never
  trusted and never failed: Windows may still fetch a missing intermediate when the certificate is used.

**What is not checked.** Chains are traced by name, as far as the computer's own stores go. No signature, revocation
list, OCSP responder or download is checked, and nothing is fetched; a pass says so. Certificates in a user's store,
the Remote Desktop store and Windows' own service stores are not read. Nothing about a certificate is changed. These
are observations, not settings: a security policy cannot require them, and no authority is read for them. The
certificate read has never run on real Windows; the Windows lab job runs it on GitHub's Windows Server runner
([Lab testing](lab-testing.md)), and the catalog still marks the check *simulated only* until a lab run is recorded.

## macOS and Linux (0.126)

The read-only [Linux and macOS agents](inventory.md#linux-devices-032) send a short list of security facts with
their inventory, every six hours (and when someone clicks *Refresh* on the device). Each fact is one word from a
closed list, and the server judges them into the same kind of finding as Windows'. They need agent 0.126.0;
older agents send none, and their computers show *Not reported yet*.

**What the agents run.** Only commands that report. Nothing goes through `sudo`, nothing is enabled, reloaded or
written (beyond the agent's own temporary directory). On Linux the firewall and APT reads are cut off after ten
seconds where `timeout` exists; macOS has no `timeout`, and its five reads are local status queries.

| | Command or file | Fact |
|---|---|---|
| macOS | `fdesetup status` | FileVault on, off, encrypting or decrypting |
| | `spctl --status` | Gatekeeper enabled or disabled |
| | `csrutil status` | System Integrity Protection enabled, disabled or a custom configuration |
| | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | The application firewall on, off or blocking everything |
| | `defaults read` of `com.apple.SoftwareUpdate` (a configuration profile's `/Library/Managed Preferences` copy first) | Automatic checking, security responses and system files, automatic download, macOS updates installed automatically |
| Linux | `ufw status`, `firewall-cmd --state`, `nft list chains` | ufw active, firewalld running, an nftables input chain that drops by default |
| | `findmnt -nvro SOURCE /`, then `lsblk -nrso TYPE` on that device | A `crypt` (LUKS) layer under the root filesystem |
| | `apt-config dump`; is `unattended-upgrade` installed | APT's `Unattended-Upgrade` setting |
| | `/etc/systemd/system/timers.target.wants/`, `/etc/dnf/automatic.conf` | Which dnf-automatic timer is enabled, and `apply_updates` |
| | `/etc/ssh/sshd_config` and the files it `Include`s | `PermitRootLogin` and `PasswordAuthentication`, the first value as sshd reads them |
| | `/sys/kernel/security/lsm`, `/sys/fs/selinux/enforce`, AppArmor's `profiles` | SELinux enforcing, AppArmor enforcing a profile |
| macOS (0.145) | `dscl . -read /Groups/admin GroupMembership` | How many accounts besides root are in the admin group: a number, never a name |
| | The modification time (`find -mtime`) of XProtect's `Info.plist`, the system copy and the one macOS 15 updates in `/var/protected/xprotect` | XProtect's definitions under 30, 31–60 or over 60 days old (the newer copy counts) |
| | `profiles status -type enrollment`, `profiles list`, and whether `/Library/Managed Preferences` holds the firewall's, Gatekeeper's and Software Update's file | Enrolled in an MDM, any configuration profile installed, a profile managing that setting (presence only: no profile name or identifier leaves the Mac) |
| Linux (0.145) | `getent group sudo wheel` | How many accounts besides root are in the sudo and wheel groups: a number, never a name |
| | Is `freshclam` installed, or `/var/lib/clamav` there; the modification time of `daily.cld` (or `daily.cvd`) | ClamAV installed or not; its daily signatures under 8, 8–30 or over 30 days old |
| | Whether these files are there (never read): Puppet's `puppet.conf` or `/opt/puppetlabs/bin/puppet`, Chef's `client.rb` or `chef-client`, Salt's `minion` or `minion.d`, an `ansible-pull` cron file or timer, Landscape's `client.conf` | Configuration management on the computer |

**What cannot be read stays unknown.** A fact the agent cannot read is not sent at all — never "off". Where a tool
is not installed, refuses (it needs more than the agent has), is cut off, or answers with words
not in the list, the control it feeds is *unknown*. Both agents run as root, so most of this is about tools that
are missing; the same script run by hand as another user reads most of it as *unknown*. Specifically:

- `ufw status` and `nft list chains` answer only to root. Firewall rules loaded only through `iptables-legacy` are
  not read, so the firewall control fails only when ufw, firewalld and nftables were all read and none was on.
- A root filesystem that is not a block device (ZFS, Btrfs on several devices, a container's overlay) is *unknown*.
- An `sshd_config` or included file that cannot be read makes every SSH value after it *unknown*. An `Include`
  inside an included file is not followed and counts the same way. Settings under a `Match` block are not global
  and are ignored.
- An unreadable AppArmor profile list (it is root's) is *unknown*, not "no profiles".
- On macOS, Software Update keeps no value until one is changed: with neither recorded, the updates control is
  *unknown*, not the macOS default.
- (0.145) No `GroupMembership` in the admin group, or no sudo or wheel group (and, from 0.180, no sudoers
  grant), is *unknown*, never "no administrators".
- (0.180) The administrator counts take in every source, still as a count and never a name. On Linux: the sudo
  and wheel groups' members, accounts whose primary group is one of them (`getent passwd`), and everyone a
  sudoers line lets run `ALL` (`/etc/sudoers`, `/etc/sudoers.d`, and the files they `@include`, one level): a
  user, a `%group` (its members and primary members), `#uid`, `%#gid` and a `User_Alias`, each counted once;
  `ALL` as the user is everyone (*more than ten*). On macOS: the admin group's direct members, local accounts
  whose primary group is admin's, and the members of every group nested in admin, followed by GUID through the
  directory search path (at most four levels and 32 groups). With every source read the agent says so
  (`adminSources=all`). When a sudoers file cannot be read (the agent is not root) it says `unreadable`; when
  something named could not be followed (a netgroup, a non-Unix or quoted group, a nested include, a directory
  group not found or listed only by GUID, the account list) it says `partial`. Such a count is a floor: above
  three it still fails, at or under three it is *unknown* with the reason, never a pass. A report from an agent
  before 0.180 sends no `adminSources`, counted only direct members, and is read the same way.
- (0.145) An XProtect or ClamAV database whose age cannot be read is *unknown*. ClamAV not installed is *not
  applicable*, never a failure; other Linux antivirus agents are not read.

**Defaults are said out loud.** Not set is read as the documented default only when every file was read: OpenSSH's
`PermitRootLogin` default is `prohibit-password` (keys only, from 7.0), so not set passes; its
`PasswordAuthentication` default is `yes`, so not set fails; APT's `Unattended-Upgrade` default is off, and
dnf-automatic's `apply_updates` default is `no`. The evidence says *Not set; …'s default: …*.

| Control | Severity | Pass | Fail |
|---|---|---|---|
| `mac.filevault.enabled` | **critical** | FileVault on | Off, still encrypting, or decrypting |
| `mac.gatekeeper.enabled` | high | Enabled | Disabled |
| `mac.sip.enabled` | high | Enabled | Disabled, or a custom configuration |
| `mac.firewall.enabled` | high | On, or blocking all incoming | Off |
| `mac.updates.automatic` | medium | Automatic checking and security responses both on | Either off |
| `linux.disk.root_encrypted` | **critical** | A LUKS layer under `/` | None |
| `linux.firewall.active` | high | ufw active, firewalld running, or an nftables input chain dropping by default | All three read, none on |
| `linux.updates.automatic` | medium | unattended-upgrades installed and on, or dnf-automatic installing | Off, not installed, or download only |
| `linux.ssh.root_login` | high | `no`, keys only, or not set | `yes` (*not applicable* with no sshd) |
| `linux.ssh.password_auth` | medium | `no` | `yes` or not set (*not applicable* with no sshd) |
| `linux.mac.enforcing` | medium | SELinux enforcing, or AppArmor enforcing a profile | Both read, neither enforcing |
| `mac.admins.count` (0.145) | medium | At most three accounts besides root can administer the Mac, every source read (0.180) | More than three |
| `mac.xprotect.current` (0.145) | medium | Definitions updated within 60 days (Apple ships them every few weeks) | Over 60 days old |
| `linux.admins.count` (0.145) | medium | At most three accounts besides root can become root through sudo, every source read (0.180) | More than three |
| `linux.antivirus.clamav` (0.145) | medium | Daily signatures updated within a week | Older (*not applicable* without ClamAV) |

From 0.170 the two administrator counts were labelled **Partial count** wherever they were shown, with what they
leave out. From 0.180 (`sec.posix-admin-group-complete`) the label is per reading: a count with every source read
carries none, and one that is a floor (an older agent, an unreadable sudoers file, something not followed) carries
the reason, on the device and in the Center. The basis carries `adminSources` only when the agent sent it, so an
older agent's fingerprint is unchanged. The antivirus controls name their product: **XProtect** (`mac.xprotect.current`),
**ClamAV** (`linux.antivirus.clamav`) and **Microsoft Defender Antivirus** (every `win.defender.*` control). None of
it has been read on a real managed Mac or Linux host (`sec.posix-managed-hosts-lab`).

The four 0.145 controls are observations, as Windows' administrators and signatures are: a security policy
cannot require them and no authority is read for them. The threshold of three is Windows' own
(`THRESHOLDS.adminUsersWarn`).

The two critical controls are BitLocker's counterparts: like it, they cap the posture score at 49 when they fail
and **can never be excepted**. A Software Update value set by a configuration profile is shown as *managed by an
MDM*. Not in 0.126: the administrators group, XProtect and other antivirus, the screen lock (a per-user setting the
root agent does not read) and the Linux kernel's own hardening; each is a roadmap item.

A computer is judged only against its own platform's controls: a Mac never shows a Windows or Linux finding, and in
the posture score the other platforms' controls are *unsupported*, which counts neither way.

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

## Who manages a setting (0.128)

Each finding also says who manages its setting on the computer: **Group Policy**, an **MDM** such as
Intune, **Configuration Manager**, the **Defender portal**, **none found**, or **not known**. It is read from
the same `security_baseline` check, and only from whether a value exists:

- **Group Policy**: a value under `HKLM\SOFTWARE\Policies\…` for that setting is present.
- **MDM**: a value under `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\…` (or the firewall's
  MDM store) is present.
- **Defender's tamper protection**: Defender's own word for who set it (`TamperProtectionSource`): Intune,
  Configuration Manager or the Defender portal; the Windows Security app or a signature update is none.

The check never reads what such a value holds, only whether it is there, and reads no account, SID, path
or command line. Where both are present, MDM is named.

**Not known is never none.** A location that could not be read, an agent older than 0.128, a result too
large to keep, and a reading older than the finding's freshness limit are *not known*. So are the controls
where another authority leaves nothing Windows reports: the security options (UAC, NTLM, anonymous
access), LSA protection and AutoRun, which Group Policy writes in the same place a local change does;
Secure Boot, a firmware setting; SMB 1.0 and the Guest account. There is no *Rem0te* value: Rem0te sets
nothing on a computer.

**A managed device is not "none" (0.142).** An MDM can manage a setting through a location that is not on
the list, and Configuration Manager through its own client. So on a device whose latest Windows Update
scan (at most four days old) shows an MDM update policy (*enrolled in an MDM*) or the CcmExec service (*the
Configuration Manager client*), a setting none of the listed locations holds reads as *not known* when
shown, and the Security tab says why. What is stored is unchanged, and nothing new is read on the device:
the signals are the scan's own `managers`. A device with no recent scan keeps the stored reading.

**MDM enrolment, read directly (0.147).** The `security_baseline` check also asks whether the device is
enrolled in an MDM at all, so an MDM that sets no update policy is seen too. It looks at the enrolments
under `HKLM\SOFTWARE\Microsoft\Enrollments` (only those named by a GUID, at most 64) and asks only
whether one has a discovery service address (`DiscoveryServiceFullURL`), the mark of an MDM enrolment. It
never reads that address, the UPN, the provider or any id; one word leaves the device: *enrolled*, *not
enrolled*, *never enrolled* or *could not be read*. On an enrolled device a setting none of the listed
locations holds is stored and shown as *not known* rather than *none*, and the Security tab names the
signal (*enrolled in an MDM*). An enrolment never names MDM as the authority of a particular setting: it
says the device is managed, not that this setting is. An agent older than 0.147, or an enrolment that
could not be read, changes nothing. It has not yet run on a real Windows device.

Authority is not part of the judgement or its fingerprint: a finding Group Policy manages still passes or
fails on what the computer has, and no exception re-opens because the authority was read. A finding
written before any baseline result is *not known* until one arrives; when it does, the other checks'
findings take its reading, each only over an older one. What a policy does with it is in
[Security policies](security-policies.md#another-authority-0128).

**macOS and Linux (0.145).** The agents report presence facts with the other security facts, and the
same rule applies: a value present names its authority, every place read and empty is none, anything
unread is *not known*.

- **macOS.** A configuration profile's managed preference for the setting (the firewall's
  `com.apple.security.firewall`, Gatekeeper's `com.apple.systempolicy.control`, Software Update's
  `com.apple.SoftwareUpdate` in `/Library/Managed Preferences`) names *an MDM*, whether an MDM or a person
  installed the profile, as a Windows PolicyManager value does. Without one, a Mac enrolled in an MDM, or
  with any configuration profile installed, is *not known* for that setting: a profile can manage it in
  a way the folder does not show. Not enrolled and no profile is none. FileVault and System Integrity
  Protection have no managed preference to look for, so they are none or *not known* by the same two
  facts.
- **Linux.** There is no per-setting location. A Puppet, Chef or Salt agent, a scheduled `ansible-pull` or
  Landscape's client makes every setting *not known* (the trace says the computer is managed, not that this
  setting is), never names an authority; none of them is none. Ansible run from another computer leaves
  nothing on the host and is not seen.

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

The history is kept for 400 days (0.139, the owner's decision). Older status changes are deleted by the
[retention sweep](data-retention.md); the current finding of every control is never deleted by it, however old.
The window is fixed in the code and cannot be changed from the console.

Findings are not written to the audit log one by one: a daily check on every computer would bury it. The check run a
person asks for is audited as every diagnostic is.

## Reading them

`GET /api/v1/endpoints/:id/security-findings` returns every control of the computer's platform (Windows, macOS
or Linux; `source` says *diagnostics* or *inventory*) with its effective
status (stale already turned into unknown), the stored evidence, the fingerprint, who manages it, coverage,
freshness and the last fifty status changes. It needs *View computers* and sees only computers you can see; any
other computer is a 404, exactly as for its diagnostics. There is no write route. To assess a Windows computer now,
run the security checks from the Diagnostics tab; a Mac or Linux computer is assessed with its next inventory
(*Refresh* on the device).

## Fix requests from a PSA (0.149, 0.153)

A PSA may ask, through the public API, for one failing finding to be fixed
([PUBLIC-API.md](PUBLIC-API.md#security-requests-re-check-and-request-a-fix)). People with *Configure security*
see the open request on the device's Security tab, with links to the flows that can fix its control (an approved
script, a schedule for the customer, a security policy and, for antivirus signatures, the Patches tab). The links
only open those pages, which ask for every approval and confirmation they always ask for. When the finding next
reads a fresh pass taken after the request, Rem0te closes the request itself (*resolved*, audited as
`SECURITY_REMEDIATION_RESOLVED`); an unknown, stale or excepted reading never closes one. The PSA reads the
outcome back by the request's id.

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
| Who manages a setting (0.128) | **No** | The collector under pwsh against stub cmdlets: a Group Policy value, an MDM value, an unreadable key, Intune's tamper source, and no Defender; every declaration and `detectAuthority` case (`unit-security-authority.mjs`) | Through the device's own result route on a real API and database (`e2e-security-authority.mjs`) |
| MDM enrolment read directly (0.147) | **No** (from 0.155 the Windows lab runs it on GitHub's never-enrolled Windows Server runner, then against a synthetic `Enrollments\<GUID>` key, as the administrator and as SYSTEM; no run recorded yet; no real Intune, Entra-joined or co-managed device) | `Get-Rem0tePalEnrolment` under pwsh against stub cmdlets: an MDM enrolment, enrolments with no MDM's mark, never enrolled; its address, UPN and id never in the output (`unit-security-authority.mjs`) | Results posted through the device's result route on a real API and database: none turned unknown, the signal shown, an older agent unchanged (`e2e-security-authority.mjs`) |
| The certificate read (0.140) | **No** (the Windows lab job runs it on GitHub's Windows Server runner; no run recorded yet) | `Get-Rem0tePalCerts` under pwsh against a stub certificate provider: a domain computer, unreadable trust stores, an unreadable Personal store, sixty certificates; no subject, private key or export (`unit-security-certificates.mjs`) | Results posted through the device's result route on a real API and database (`e2e-security-certificates.mjs`) |
| The macOS and Linux reads (0.126; 0.145's counts, ages and presence facts; 0.180's complete administrator counts) | **No** (from 0.155 the POSIX lab runs them on GitHub's macOS and Ubuntu runners as the user, as root and in the agent's own launchd or systemd context, [lab testing](lab-testing.md); no run recorded yet; no Fedora/RHEL, encrypted root, FileVault on or custom SIP) | The generated blocks run under sh against stub commands in a hardened, a weak, an unreadable and an empty world; every judge, and the parser against hostile input (`unit-security-posix.mjs`) | The real generated agents against a real API and database, with stubs and a scratch filesystem (`e2e-linux-agent.mjs`, `e2e-macos-agent.mjs`); the Linux run also reads this host's own files as an unprivileged user |

`check-security-invariants.mjs` §114 checks the rules on this page, §50 the widening of what may run with no
requester, §119 the macOS and Linux reads (the exact commands, nothing omitted reported as false, the parser),
§121 who manages a setting (presence only, not known never none), §132 the certificate read (four
LocalMachine stores by fixed path, six fields, no subject or key, unknown never pass), and §137 the 0.145
macOS and Linux counts, ages and presence facts (no name, a trace never names an authority), and §170 the 0.180
complete administrator counts (the exact reads, counts never names, a floor never a pass).
