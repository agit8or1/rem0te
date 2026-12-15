# rem0te-install-verified.ps1 - the verified Rem0te install for Windows
# (sec.windows-install-pinned-bootstrap, docs/security-invariants.md section 204).
#
# The console's command downloads this file, refuses it unless its SHA-256 is
# the one written into the command, and runs it with these arguments:
#
#   -Portal https://rem0te.example.com -RootSha256 <64 hex> -Token <hex>
#   -RelayHost <relay host> -RelayKey <relay public key>
#
# -RelayHost and -RelayKey (0.217, section 212) are the RustDesk relay the
# console's command names, passed to the agent as --relay-host/--relay-key:
# the agent pins them and only compares the portal's relay with them, so a
# portal that is not the real one cannot choose the relay. Without them (a
# command from before 0.217) the agent pins the portal's relay, as before.
#
# It can also be saved and run as a file, by an administrator or as SYSTEM:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File rem0te-install-verified.ps1 -Portal ... -RootSha256 ... -Token ...
#
# The plain command (irm ... | iex) runs whatever the portal's address serves,
# and the short script it serves pins the signed agent's SHA-256 - but the
# portal supplies both. This script runs only the agent the release signer
# signed, whatever the portal or the network hand it:
#
#   1. it proves its own Ed25519 verifier (below: Windows PowerShell 5.1 has
#      none) against RFC 8032 test vectors, and that a damaged signature fails;
#   2. it fetches the signed repository's first root (1.root.json) and refuses
#      it unless its SHA-256 is -RootSha256: the one value you take from
#      somewhere other than the portal (`sudo rem0te-signed-status` on the
#      server prints it; it is the root the signed agent embeds);
#   3. it walks any newer roots (each signed by a threshold of the previous
#      root's keys and of its own), then timestamp -> snapshot -> targets, each
#      signed by a threshold of the keys the root names for it, unexpired, the
#      version its parent names, and never older than what this computer saw
#      last time (HKLM\SOFTWARE\Rem0te\InstallTrust);
#   4. it downloads windows/rem0te-agent.exe and refuses it unless its length
#      and SHA-256 are the ones signed targets metadata gives;
#   5. only then does it run it, from a new folder only SYSTEM and
#      Administrators can write: `rem0te-agent.exe install --portal <host>
#      --token <token> [--relay-host <h> --relay-key <k>]`. The agent then verifies the installer, RustDesk and
#      the tray against the root compiled into it.
#
# The portal is only a mirror: it serves the metadata, the canonical bytes
# each signature covers (GET /public/updates/posix/<stem>.signed and .sigs,
# the same view the Linux and macOS bootstrap reads) and the signed files.
# Bytes it changes fail a signature or a hash, and nothing runs. Any failure
# stops here with "refused" and nothing installed; there is no fallback to an
# unverified download.
#
# Windows PowerShell 5.1 (.NET Framework 4.5 or later) and PowerShell 7. ASCII
# only, no byte order mark: the command decodes it as UTF-8.
[CmdletBinding()]
param(
    [string]$Portal = '',
    [string]$RootSha256 = '',
    [string]$Token = '',
    [string]$RelayHost = '',
    [string]$RelayKey = '',
    [string]$StateFile = '',
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:Rem0teAsFile = [bool]$MyInvocation.MyCommand.Path

function Stop-Rem0te([string]$why) { throw ('REM0TE-REFUSED: ' + $why) }
function Say([string]$m) { Write-Host ('rem0te: ' + $m) }

# region ed25519
# Ed25519 signature verification (RFC 8032 section 5.1.7), with
# System.Numerics.BigInteger: Windows PowerShell 5.1 and .NET Framework have
# no Ed25519. Cofactorless, as Go's crypto/ed25519 verifies: [S]B - [k]A must
# encode to exactly R. S must be below L; A must decode to a point (y below p).
# Public values only: nothing here needs to be constant-time.
try { Add-Type -AssemblyName System.Numerics -ErrorAction Stop } catch { }
$script:EdP = [System.Numerics.BigInteger]::Pow(2, 255) - 19
$script:EdL = [System.Numerics.BigInteger]::Pow(2, 252) + [System.Numerics.BigInteger]::Parse('27742317777372353535851937790883648493')
function EdMod([System.Numerics.BigInteger]$a) {
    $r = [System.Numerics.BigInteger]::Remainder($a, $script:EdP)
    if ($r.Sign -lt 0) { $r = $r + $script:EdP }
    return $r
}
function EdInv([System.Numerics.BigInteger]$a) { return [System.Numerics.BigInteger]::ModPow((EdMod $a), $script:EdP - 2, $script:EdP) }
$script:EdD = EdMod ([System.Numerics.BigInteger]::Parse('-121665') * (EdInv 121666))
$script:Ed2D = EdMod ($script:EdD * 2)
$script:EdI = [System.Numerics.BigInteger]::ModPow(2, [System.Numerics.BigInteger]::Divide($script:EdP - 1, 4), $script:EdP)

function EdFromLE([byte[]]$b) {
    $c = New-Object byte[] ($b.Length + 1)
    [Array]::Copy($b, $c, $b.Length)
    return New-Object System.Numerics.BigInteger (, $c)
}
function EdToLE32([System.Numerics.BigInteger]$n) {
    $raw = $n.ToByteArray()
    $out = New-Object byte[] 32
    [Array]::Copy($raw, $out, [Math]::Min(32, $raw.Length))
    return , $out
}
# Points are arrays of four BigIntegers: extended coordinates X, Y, Z, T.
# Coordinates stay reduced but may be negative here (Remainder keeps the
# dividend's sign): the same residues, normalised by EdEncode.
function EdAdd($p, $q) {
    $mod = $script:EdP
    $a = [System.Numerics.BigInteger]::Remainder(($p[1] - $p[0]) * ($q[1] - $q[0]), $mod)
    $b = [System.Numerics.BigInteger]::Remainder(($p[1] + $p[0]) * ($q[1] + $q[0]), $mod)
    $c = [System.Numerics.BigInteger]::Remainder([System.Numerics.BigInteger]::Remainder($p[3] * $script:Ed2D, $mod) * $q[3], $mod)
    $d = [System.Numerics.BigInteger]::Remainder(($p[2] + $p[2]) * $q[2], $mod)
    $e = $b - $a; $f = $d - $c; $g = $d + $c; $h = $b + $a
    return , @([System.Numerics.BigInteger]::Remainder($e * $f, $mod), [System.Numerics.BigInteger]::Remainder($g * $h, $mod), [System.Numerics.BigInteger]::Remainder($f * $g, $mod), [System.Numerics.BigInteger]::Remainder($e * $h, $mod))
}
function EdDecode([byte[]]$s) {
    if ($s.Length -ne 32) { return $null }
    $c = [byte[]]$s.Clone()
    $sign = ($c[31] -shr 7) -band 1
    $c[31] = $c[31] -band 0x7f
    $y = EdFromLE $c
    if ($y -ge $script:EdP) { return $null }
    $y2 = EdMod ($y * $y)
    $u = EdMod ($y2 - 1)
    $v = EdMod ($script:EdD * $y2 + 1)
    $v3 = EdMod ($v * $v * $v)
    $x = EdMod ($u * $v3 * [System.Numerics.BigInteger]::ModPow((EdMod ($u * $v3 * $v3 * $v)), [System.Numerics.BigInteger]::Divide($script:EdP - 5, 8), $script:EdP))
    $vx2 = EdMod ($v * $x * $x)
    if ($vx2 -ne $u) {
        if ($vx2 -eq (EdMod ($script:EdP - $u))) { $x = EdMod ($x * $script:EdI) } else { return $null }
    }
    if ($x.IsZero -and $sign -eq 1) { return $null }
    if ([int]($x % 2) -ne $sign) { $x = $script:EdP - $x }
    return , @($x, $y, [System.Numerics.BigInteger]::One, (EdMod ($x * $y)))
}
function EdEncode($p) {
    $zi = EdInv $p[2]
    $x = EdMod ($p[0] * $zi); $y = EdMod ($p[1] * $zi)
    $out = EdToLE32 $y
    if (-not $x.IsEven) { $out[31] = $out[31] -bor 0x80 }
    return , $out
}
$script:EdBy = EdMod (4 * (EdInv 5))
$script:EdB = $null
function EdBase {
    if ($null -eq $script:EdB) {
        $enc = EdToLE32 $script:EdBy
        $script:EdB = EdDecode $enc
    }
    return , $script:EdB
}
# Test-Rem0teEd25519 PUBLIC-KEY-BYTES SIGNATURE-BYTES MESSAGE-BYTES -> $true only for a valid signature.
function Test-Rem0teEd25519([byte[]]$Public, [byte[]]$Signature, [byte[]]$Message) {
    if ($null -eq $Public -or $null -eq $Signature -or $null -eq $Message) { return $false }
    if ($Public.Length -ne 32 -or $Signature.Length -ne 64) { return $false }
    $A = EdDecode $Public
    if ($null -eq $A) { return $false }
    $Rb = New-Object byte[] 32; [Array]::Copy($Signature, 0, $Rb, 0, 32)
    $Sb = New-Object byte[] 32; [Array]::Copy($Signature, 32, $Sb, 0, 32)
    $S = EdFromLE $Sb
    if ($S -ge $script:EdL) { return $false }
    $ms = New-Object System.IO.MemoryStream
    $ms.Write($Rb, 0, 32); $ms.Write($Public, 0, 32); $ms.Write($Message, 0, $Message.Length)
    $sha = [System.Security.Cryptography.SHA512]::Create()
    $k = [System.Numerics.BigInteger]::Remainder((EdFromLE ($sha.ComputeHash($ms.ToArray()))), $script:EdL)
    $sha.Dispose()
    # [S]B + [k](-A), one doubling chain (Straus).
    $negA = @((EdMod ($script:EdP - $A[0])), $A[1], $A[2], (EdMod ($script:EdP - $A[3])))
    $B = EdBase
    $BnA = EdAdd $B $negA
    $sB = EdToLE32 $S; $kB = EdToLE32 $k
    $Q = @([System.Numerics.BigInteger]::Zero, [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::One, [System.Numerics.BigInteger]::Zero)
    for ($i = 255; $i -ge 0; $i--) {
        $Q = EdAdd $Q $Q
        $bs = ($sB[$i -shr 3] -shr ($i -band 7)) -band 1
        $bk = ($kB[$i -shr 3] -shr ($i -band 7)) -band 1
        if ($bs -eq 1 -and $bk -eq 1) { $Q = EdAdd $Q $BnA }
        elseif ($bs -eq 1) { $Q = EdAdd $Q $B }
        elseif ($bk -eq 1) { $Q = EdAdd $Q $negA }
    }
    $enc = EdEncode $Q
    for ($j = 0; $j -lt 32; $j++) { if ($enc[$j] -ne $Rb[$j]) { return $false } }
    return $true
}
function ConvertFrom-Rem0teHex([string]$h) {
    if ($null -eq $h -or ($h.Length % 2) -ne 0 -or $h -notmatch '^[0-9a-f]*$') { return $null }
    $b = New-Object byte[] ($h.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) }
    return , $b
}
# endregion ed25519

function Get-Rem0teSha256([byte[]]$b) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($h.ComputeHash($b) | ForEach-Object { $_.ToString('x2') })) } finally { $h.Dispose() }
}

function Invoke-Rem0teVerifiedInstall {
    # ---- Arguments --------------------------------------------------------
    $onWindows = ($PSVersionTable.PSEdition -ne 'Core') -or ($IsWindows -eq $true)
    if ($Portal -match '^https://([A-Za-z0-9.-]{1,253}(:[1-9][0-9]{0,4})?)/?$') { $portalHost = $Matches[1] }
    elseif ($Portal -match '^http://((127\.0\.0\.1|localhost):[1-9][0-9]{0,4})/?$') { $portalHost = $Matches[1] }
    else { Stop-Rem0te ("-Portal must be https://<host>[:<port>], with no path (got '" + $Portal + "')") }
    if ($portalHost -match '\.\.') { Stop-Rem0te '-Portal is not a host name' }
    $api = $Portal.TrimEnd('/') + '/api/v1'
    if ($RootSha256 -cnotmatch '^[0-9a-f]{64}$') { Stop-Rem0te '-RootSha256 must be 64 lower-case hex characters' }
    # 0.217 (section 212): both or neither, in the form the portal stores
    # them and the agent and the signed script check again.
    $relayArgs = @()
    if ($RelayHost -or $RelayKey) {
        if ($RelayHost -cnotmatch '^[A-Za-z0-9._-]{1,253}\z' -or $RelayHost -match '\.\.' -or $RelayHost.StartsWith('.')) { Stop-Rem0te '-RelayHost must be a host name with no scheme, port or path' }
        if ($RelayKey -cnotmatch '^[A-Za-z0-9+/]{16,512}={0,2}\z') { Stop-Rem0te '-RelayKey must be the relay public key as the console shows it (base64)' }
        $relayArgs = @('--relay-host', $RelayHost, '--relay-key', $RelayKey)
    }
    if (-not $VerifyOnly) {
        if ($Token -notmatch '^[A-Fa-f0-9]{16,128}$') { Stop-Rem0te '-Token is not an enrolment token or deployment key' }
        if (-not $onWindows) { Stop-Rem0te 'this is not Windows (use -VerifyOnly to check a release from here)' }
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $admin) { Stop-Rem0te 'run this in PowerShell as administrator (or as SYSTEM)' }
    }
    if ($StateFile -and -not [IO.Path]::IsPathRooted($StateFile)) { Stop-Rem0te '-StateFile must be an absolute path' }
    if ($PSVersionTable.PSEdition -ne 'Core') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    # ---- 1. A verifier that works -----------------------------------------
    # RFC 8032 section 7.1, tests 1, 2 and 3; and test 2 with its last byte changed.
    $kat = @(
        @('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b', '', $true),
        @('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00', '72', $true),
        @('fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a', 'af82', $true),
        @('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c01', '72', $false),
        @('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00', '73', $false)
    )
    foreach ($t in $kat) {
        $got = Test-Rem0teEd25519 (ConvertFrom-Rem0teHex $t[0]) (ConvertFrom-Rem0teHex $t[1]) (ConvertFrom-Rem0teHex $t[2])
        if ($got -ne $t[3]) { Stop-Rem0te 'this PowerShell does not verify the RFC 8032 Ed25519 test vectors correctly; nothing can be checked here' }
    }
    Say ('verifier: Ed25519 (RFC 8032 vectors pass), PowerShell ' + $PSVersionTable.PSVersion.ToString())

    # ---- Fetching (the portal is a mirror; nothing it sends is trusted unchecked)
    function Get-Rem0teBytes([string]$rel, [long]$max, [switch]$AllowMissing) {
        $url = $api + '/' + $rel
        $resp = $null
        try {
            $req = [System.Net.HttpWebRequest]::Create($url)
            $req.UserAgent = 'rem0te-install-verified'
            $req.AllowAutoRedirect = $false
            $req.Timeout = 120000
            $req.ReadWriteTimeout = 120000
            $resp = $req.GetResponse()
        } catch {
            $ex = $_.Exception
            while ($null -ne $ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
            if ($AllowMissing -and $null -ne $ex -and $null -ne $ex.Response -and [int]$ex.Response.StatusCode -eq 404) { return $null }
            Stop-Rem0te ('could not fetch ' + $rel + ' from ' + $Portal)
        }
        try {
            if ([int]$resp.StatusCode -ne 200) { Stop-Rem0te ('could not fetch ' + $rel + ' from ' + $Portal + ' (HTTP ' + [int]$resp.StatusCode + ')') }
            $in = $resp.GetResponseStream()
            $ms = New-Object System.IO.MemoryStream
            $buf = New-Object byte[] 65536
            while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
                $ms.Write($buf, 0, $n)
                if ($ms.Length -gt $max) { Stop-Rem0te ($rel + ' is larger than ' + $max + ' bytes') }
            }
            return , $ms.ToArray()
        } finally { $resp.Close() }
    }

    # ---- Signatures --------------------------------------------------------
    # verify ROLE SIGNED-BYTES SIGS-TEXT TRUSTED-ROOT: a threshold of distinct
    # keys that root names for ROLE signed exactly these bytes.
    function Test-Rem0teRole([string]$role, [byte[]]$signed, [byte[]]$sigs, $root) {
        $r = $root.roles.$role
        if ($null -eq $r) { return $false }
        $thr = 0
        if (-not [int]::TryParse([string]$r.threshold, [ref]$thr) -or $thr -lt 1) { return $false }
        $ids = @($r.keyids | ForEach-Object { [string]$_ })
        $seen = @{}
        $good = 0
        $lines = [Text.Encoding]::ASCII.GetString($sigs) -split "`n"
        if ($lines.Count -gt 33) { $lines = $lines[0..32] }
        foreach ($line in $lines) {
            if ($line -cnotmatch '^([0-9a-f]{64}) ([0-9a-f]{128})$') { continue }
            $kid = $Matches[1]; $sig = $Matches[2]
            if ($seen.ContainsKey($kid) -or ($ids -cnotcontains $kid)) { continue }
            $k = $root.keys.$kid
            if ($null -eq $k -or [string]$k.keytype -cne 'ed25519' -or [string]$k.scheme -cne 'ed25519') { continue }
            $pub = [string]$k.keyval.public
            if ($pub -cnotmatch '^[0-9a-f]{64}$') { continue }
            if (Test-Rem0teEd25519 (ConvertFrom-Rem0teHex $pub) (ConvertFrom-Rem0teHex $sig) $signed) { $seen[$kid] = $true; $good++ }
        }
        return ($good -ge $thr)
    }
    function ConvertFrom-Rem0teJson([byte[]]$b, [string]$what) {
        try { return ([Text.Encoding]::UTF8.GetString($b) | ConvertFrom-Json) } catch { Stop-Rem0te ($what + ' is not readable JSON') }
    }
    $now = [DateTime]::UtcNow
    function Test-Rem0teUnexpired($doc) {
        $e = $doc.expires
        if ($e -is [DateTime]) { $when = $e.ToUniversalTime() }
        else {
            $s = [string]$e
            if ($s -notmatch '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?Z$') { return $false }
            $when = [DateTime]::ParseExact($Matches[1], 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal')
        }
        return ($when -gt $now)
    }
    function Get-Rem0teVersion($v, [string]$what) {
        $n = 0L
        if ($null -eq $v -or [string]$v -notmatch '^[0-9]{1,12}$' -or -not [long]::TryParse([string]$v, [ref]$n)) { Stop-Rem0te ($what + ' is not a version number') }
        return $n
    }

    # ---- Last time's versions (rollback) ------------------------------------
    $regKey = 'HKLM:\SOFTWARE\Rem0te\InstallTrust'
    $old = @{ root = 0L; timestamp = 0L; snapshot = 0L; targets = 0L }
    if ($StateFile) {
        if (Test-Path -LiteralPath $StateFile) {
            $item = Get-Item -LiteralPath $StateFile -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-Rem0te ($StateFile + ' is a link') }
            foreach ($l in [IO.File]::ReadAllLines($StateFile)) {
                if ($l -match '^(root|timestamp|snapshot|targets)=([0-9]{1,12})$') { $old[$Matches[1]] = [long]$Matches[2] }
            }
        }
    } elseif ($onWindows -and (Test-Path $regKey)) {
        $p = Get-ItemProperty -Path $regKey
        foreach ($n in 'root', 'timestamp', 'snapshot', 'targets') {
            $v = [string]$p.$n
            if ($v -match '^[0-9]{1,12}$') { $old[$n] = [long]$v }
        }
    }
    function Assert-NotOlder([string]$what, [long]$got, [long]$seen) {
        if ($got -lt $seen) { Stop-Rem0te ('the portal served ' + $what + ' version ' + $got + ', older than version ' + $seen + ' this computer has already seen (a rollback)') }
    }

    # ---- 2. The pinned root --------------------------------------------------
    $root1 = Get-Rem0teBytes 'public/updates/metadata/1.root.json' 262144
    $got = Get-Rem0teSha256 $root1
    if ($got -cne $RootSha256) { Stop-Rem0te ("the portal's root of trust (1.root.json) has SHA-256 " + $got + ', not the ' + $RootSha256 + " you pinned. Check the value with 'sudo rem0te-signed-status' on the server.") }
    $root = (ConvertFrom-Rem0teJson $root1 'the pinned root').signed
    if ($null -eq $root -or [string]$root._type -cne 'root' -or [string]$root.version -ne '1') { Stop-Rem0te 'the pinned file is not version 1 of a root' }
    Say ('root of trust: 1.root.json, sha256 ' + $got + ' (pinned)')

    # ---- 3. Newer roots, each signed by the previous one and by itself -----
    $rv = 1L
    while ($rv -lt 1000) {
        $nv = $rv + 1
        $nextSigned = Get-Rem0teBytes ('public/updates/posix/' + $nv + '.root.signed') 262144 -AllowMissing
        if ($null -eq $nextSigned) { break }
        $nextSigs = Get-Rem0teBytes ('public/updates/posix/' + $nv + '.root.sigs') 16384
        if (-not (Test-Rem0teRole 'root' $nextSigned $nextSigs $root)) { Stop-Rem0te ('root version ' + $nv + ' is not signed by a threshold of root version ' + $rv + "'s keys") }
        $next = ConvertFrom-Rem0teJson $nextSigned ('root version ' + $nv)
        if ([string]$next._type -cne 'root' -or [string]$next.version -ne [string]$nv) { Stop-Rem0te ('root version ' + $nv + ' does not say it is root version ' + $nv) }
        if (-not (Test-Rem0teRole 'root' $nextSigned $nextSigs $next)) { Stop-Rem0te ('root version ' + $nv + ' is not signed by a threshold of its own keys') }
        $root = $next; $rv = $nv
    }
    if (-not (Test-Rem0teUnexpired $root)) { Stop-Rem0te ('root version ' + $rv + ' has expired') }
    Assert-NotOlder 'root' $rv $old.root

    # ---- Timestamp, snapshot, targets ----------------------------------------
    function Get-Rem0teRole([string]$role, [string]$stem) {
        $s = Get-Rem0teBytes ('public/updates/posix/' + $stem + '.signed') 4194304
        $g = Get-Rem0teBytes ('public/updates/posix/' + $stem + '.sigs') 16384
        if (-not (Test-Rem0teRole $role $s $g $root)) { Stop-Rem0te ($role + ' metadata is not signed by a threshold of the ' + $role + ' keys root version ' + $rv + ' names') }
        $doc = ConvertFrom-Rem0teJson $s ($role + ' metadata')
        if ([string]$doc._type -cne $role) { Stop-Rem0te ($role + ' metadata says it is something else') }
        if (-not (Test-Rem0teUnexpired $doc)) { Stop-Rem0te ($role + " metadata has expired: the server's signer has not refreshed it") }
        return $doc
    }
    $ts = Get-Rem0teRole 'timestamp' 'timestamp'
    $tsv = Get-Rem0teVersion $ts.version 'the timestamp version'
    $snv = Get-Rem0teVersion $ts.meta.'snapshot.json'.version 'the snapshot version the timestamp names'
    Assert-NotOlder 'timestamp' $tsv $old.timestamp
    Assert-NotOlder 'snapshot' $snv $old.snapshot
    $snap = Get-Rem0teRole 'snapshot' ([string]$snv + '.snapshot')
    if ([string]$snap.version -ne [string]$snv) { Stop-Rem0te ('the snapshot is not the version the timestamp names (' + $snv + ')') }
    $tgv = Get-Rem0teVersion $snap.meta.'targets.json'.version 'the targets version the snapshot names'
    Assert-NotOlder 'targets' $tgv $old.targets
    $targets = Get-Rem0teRole 'targets' ([string]$tgv + '.targets')
    if ([string]$targets.version -ne [string]$tgv) { Stop-Rem0te ('targets metadata is not the version the snapshot names (' + $tgv + ')') }

    # ---- 4. The agent, by its signed length and digest ----------------------
    $name = 'windows/rem0te-agent.exe'
    $t = $targets.targets.$name
    $tSha = [string]$t.hashes.sha256
    $tLen = 0L
    if ($null -eq $t -or $tSha -cnotmatch '^[0-9a-f]{64}$') { Stop-Rem0te ("this server's signed release has no " + $name + ' (publish one: sudo rem0te-signed-publish)') }
    if ([string]$t.length -notmatch '^[0-9]{1,10}$' -or -not [long]::TryParse([string]$t.length, [ref]$tLen) -or $tLen -lt 1) { Stop-Rem0te ($name + ' has no signed length') }
    $tVer = [string]$t.custom.version; if ($tVer -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { $tVer = 'unknown' }
    $tCommit = [string]$t.custom.commit; if ($tCommit -cnotmatch '^[0-9a-f]{40}$') { $tCommit = 'unknown' }
    $agent = Get-Rem0teBytes ('public/updates/targets/windows/' + $tSha + '.rem0te-agent.exe') $tLen
    if ($agent.Length -ne $tLen) { Stop-Rem0te ($name + ' is not the length signed targets metadata gives (' + $tLen + ' bytes)') }
    $got = Get-Rem0teSha256 $agent
    if ($got -cne $tSha) { Stop-Rem0te ($name + ' does not match signed targets metadata (got ' + $got + ', signed ' + $tSha + ')') }
    Say ('verified: ' + $name + ', release ' + $tVer + ' (commit ' + $tCommit + '), sha256 ' + $got + '; root v' + $rv + ', timestamp v' + $tsv + ', snapshot v' + $snv + ', targets v' + $tgv)

    # This computer now refuses anything older than what it has just verified.
    $state = 'root=' + $rv + "`ntimestamp=" + $tsv + "`nsnapshot=" + $snv + "`ntargets=" + $tgv + "`n"
    if ($StateFile) {
        if ((Test-Path -LiteralPath $StateFile) -and ((Get-Item -LiteralPath $StateFile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { Stop-Rem0te ($StateFile + ' is a link') }
        [IO.File]::WriteAllText($StateFile + '.new', $state)
        Move-Item -LiteralPath ($StateFile + '.new') -Destination $StateFile -Force
    } elseif ($onWindows -and -not $VerifyOnly) {
        if (-not (Test-Path $regKey)) { New-Item -Path $regKey -Force | Out-Null }
        foreach ($kv in @(@('root', $rv), @('timestamp', $tsv), @('snapshot', $snv), @('targets', $tgv))) {
            New-ItemProperty -Path $regKey -Name $kv[0] -Value ([string]$kv[1]) -PropertyType String -Force | Out-Null
        }
    }

    if ($VerifyOnly) { Say '-VerifyOnly: not running it'; return 0 }

    # ---- 5. Run it, from a folder only SYSTEM and Administrators can write --
    $dir = Join-Path $env:ProgramData ('Rem0te-install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' *> $null
    if ($LASTEXITCODE -ne 0) { Stop-Rem0te ('could not restrict ' + $dir + ' to SYSTEM and Administrators') }
    $exe = Join-Path $dir 'rem0te-agent.exe'
    [IO.File]::WriteAllBytes($exe, $agent)
    if ((Get-Rem0teSha256 ([IO.File]::ReadAllBytes($exe))) -cne $tSha) { Remove-Item -LiteralPath $exe -Force; Stop-Rem0te ('the agent written to ' + $exe + ' changed after it was verified') }
    $relayNote = ''; if ($relayArgs.Count) { $relayNote = ' --relay-host ' + $RelayHost }
    Say ('running ' + $name + ' install --portal ' + $portalHost + $relayNote)
    & $exe install --portal $portalHost --token $Token @relayArgs | Out-Host
    $code = $LASTEXITCODE
    # 0.217 (section 212): the agent records a portal relay that differs from
    # the one it pinned; say so here, where the person running it is looking.
    if ($relayArgs.Count -and $code -eq 0) {
        try {
            $ast = [IO.File]::ReadAllText((Join-Path $env:ProgramData 'Rem0te\agent-status.json')) | ConvertFrom-Json
            if ($ast.relayChangeRequested -eq $true) { Write-Host ('rem0te: WARNING: the relay this computer pinned differs from the one this portal names, or (installed before) from -RelayHost ' + $RelayHost + '. The pinned relay is kept (C:\ProgramData\Rem0te\agent-pin.json); check the relay in the real portal''s settings.') -ForegroundColor Yellow }
        } catch { }
    }
    if ($code -eq 0) { Write-Host 'rem0te: installed. The computer appears in Rem0te within a minute.' -ForegroundColor Green }
    else { Write-Host ('rem0te: the agent exited with ' + $code + '. C:\ProgramData\Rem0te\Logs\install.log says why.') -ForegroundColor Red }
    return $code
}

$rem0teCode = 1
try {
    $rem0teCode = Invoke-Rem0teVerifiedInstall
} catch {
    $msg = [string]$_.Exception.Message
    if ($msg.StartsWith('REM0TE-REFUSED: ')) { $msg = $msg.Substring(16) } else { $msg = 'unexpected error: ' + $msg }
    Write-Host ('rem0te: refused: ' + $msg) -ForegroundColor Red
    Write-Host 'rem0te: nothing was installed.' -ForegroundColor Red
    $rem0teCode = 1
}
# Run as a file (GPO, Intune, an RMM): its exit code is the result. Run from
# the console's command (a script block in the person's own PowerShell): no
# exit, which would close their window and its output with it; a script
# that runs the command reads $LASTEXITCODE.
$global:LASTEXITCODE = $rem0teCode
if ($script:Rem0teAsFile) { exit $rem0teCode }
