<#
.SYNOPSIS
  Install, upgrade or remove Probation as a Windows service (docs/operations.md, "Native service").
.DESCRIPTION
  install    first install: creates only what is absent, registers the service, starts it
  upgrade    stop, keep the old files as .prev, install the new ones, validate, start and check it stays up, else roll back
  uninstall  stop and delete the service, remove only what install created and recorded
  Never replaces an existing config.toml, blocklist, TLS file, key or data. The service runs as the virtual account
  NT SERVICE\Probation (no password is stored): it can read the configuration and change only its data and log directories.
  Security model: C:\ProgramData lets any user create folders, so every directory this script uses is created BY it with a
  protected ACL (SYSTEM and Administrators, then the service account) BEFORE anything is written into it, and a directory or file
  that already exists is used only if it is owned by Administrators or SYSTEM and is not a junction or other reparse point.
  Uninstall removes only paths this script computes itself, only when the record names them and this install created them.
  Package-manager registry URLs and credential entries are touched only with -ConfigureTools, and then only the lines this
  script owns. Run from an elevated PowerShell (5.1 or 7).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)][ValidateSet('install', 'upgrade', 'uninstall')][string]$Action,
  [string]$Binary,
  [string]$ConfigDir = (Join-Path $env:ProgramData 'Probation\config'),
  [string]$DataDir = (Join-Path $env:ProgramData 'Probation\data'),
  [string]$LogDir = (Join-Path $env:ProgramData 'Probation\log'),
  [string]$BinDir = (Join-Path $env:ProgramFiles 'Probation'),
  [string]$Listen = '127.0.0.1:8080',
  [string]$PublicUrl,
  [string]$TlsCert,
  [string]$TlsKey,
  [ValidatePattern('^[A-Za-z0-9_.-]+$')][string]$Name = 'Probation',
  [switch]$NoStart,
  [switch]$NoVerify,
  [switch]$DevPackage,
  [string]$CosignBundle,
  # The workflow file whose attestation gh accepts: one file under .github/workflows of the pinned repository (no other path, `..`, URL or repository).
  [ValidatePattern('^(?-i:\.github/workflows/[A-Za-z0-9_-][A-Za-z0-9._-]*\.ya?ml)\z')][string]$SignerWorkflow = '.github/workflows/release.yml',
  # The commit the attestation was built from (gh attestation verify --source-digest): required with a -SignerWorkflow other than release.yml,
  # because any writer can run such a workflow on any branch; with release.yml it is checked as well when given. 40 lower-case hex characters (ValidatePattern ignores case unless told not to).
  [ValidatePattern('^(?-i:[0-9a-f]{40})\z')][string]$SourceDigest,
  [switch]$ConfigureTools,
  [string]$NpmRc,
  [string]$PipIni = (Join-Path $env:ProgramData 'pip\pip.ini')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Res = if (Test-Path (Join-Path $Here 'deploy')) { $Here } else { Split-Path -Parent $Here }
if (-not $Binary) { $Binary = Join-Path $Here 'probation.exe' }
$BinPath = Join-Path $BinDir 'probation.exe'
$ConfigFile = Join-Path $ConfigDir 'config.toml'
$Blocklist = Join-Path $ConfigDir 'blocklist.json'
$Manifest = Join-Path $ConfigDir ".service-install-$Name"
$Account = "NT SERVICE\$Name"
$Utf8 = New-Object System.Text.UTF8Encoding($false)   # no byte-order mark, and no ANSI re-encoding of existing bytes

function Say([string]$Text) { Write-Host "==> $Text" }
function Die([string]$Text) { throw "install-service: $Text" }
if ($SignerWorkflow -cne '.github/workflows/release.yml' -and -not $SourceDigest) { Die "-SignerWorkflow $SignerWorkflow (other than the release workflow) needs -SourceDigest SHA (the commit the attestation was built from)" }

# ---- arguments: refusing is the escaping (paths end up in TOML, in a service command line and in icacls)
function Test-SafePath([string]$Label, [string]$Value, [bool]$Absolute = $true) {
  if (-not $Value) { return }
  if ($Value -notmatch '^[A-Za-z0-9._:\\/@+=,() -]+$' -or $Value -match '["''`$%&;|<>^]') { Die "${Label}: '$Value' has a character this installer does not accept" }
  if ($Value -match '(^|[\\/])\.\.([\\/]|$)') { Die "${Label}: '$Value' has a '..' component" }
  if ($Absolute -and -not [IO.Path]::IsPathRooted($Value)) { Die "${Label}: '$Value' must be an absolute path" }
}
foreach ($pair in @(@('-ConfigDir', $ConfigDir), @('-DataDir', $DataDir), @('-LogDir', $LogDir), @('-BinDir', $BinDir), @('-TlsCert', $TlsCert), @('-TlsKey', $TlsKey))) { Test-SafePath $pair[0] $pair[1] }
Test-SafePath '-Binary' $Binary
if ($Listen -notmatch '^[A-Za-z0-9._:\[\]-]+:\d+$') { Die "-Listen: '$Listen' is not host:port" }
if ($PublicUrl -and $PublicUrl -notmatch '^https://[A-Za-z0-9._:\[\]/@%+=,-]+$') { Die "-PublicUrl: '$PublicUrl' must be an https URL" }
if (($TlsCert -and -not $TlsKey) -or ($TlsKey -and -not $TlsCert)) { Die '-TlsCert and -TlsKey go together' }

function Test-Admin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Invoke-Native([string]$File, [string[]]$Arguments) {
  & $File @Arguments
  if ($LASTEXITCODE -ne 0) { Die "$File $($Arguments -join ' ') exited $LASTEXITCODE" }
}
function Get-ServiceOrNull { Get-Service -Name $Name -ErrorAction SilentlyContinue }
# The system Temp, where the verified copy is staged when it can be trusted: read once here, so a test can point it elsewhere without changing
# $env:SystemRoot, which Windows itself reads (CNG, csc) for the whole process. With no SystemRoot there is no system Temp, and the copy is
# made under the bin directory, never in a user's TEMP (security-7-1, security-7-3; the tests' first loop loads the script on Linux without one).
$script:SystemTemp = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'Temp' } else { $null }
function Write-Text([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $Utf8) }
function Read-Text([string]$Path) { if (Test-Path -LiteralPath $Path) { [IO.File]::ReadAllText($Path, $Utf8) } else { '' } }

# ---- ownership and reparse points: nothing a non-administrator controls is trusted
# SYSTEM, Administrators, TrustedInstaller
$TrustedOwnerSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

function Test-Reparse([string]$Path) {
  $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  return ($null -ne $item) -and (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}
function Assert-Trusted([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  # every existing component up to the root: a junction anywhere in the chain redirects what an admin tool then does
  $walk = [IO.Path]::GetFullPath($Path)
  while ($walk -and ($walk -ne [IO.Path]::GetPathRoot($walk))) {
    if (Test-Reparse $walk) { Die "$walk is a junction or other reparse point: refusing" }
    $walk = Split-Path -Parent $walk
  }
  # Compared as SIDs, never as names: the names are localized ("Administratoren", "SYSTEM") and a lookalike account can carry one.
  $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($owner -notin $TrustedOwnerSids) {
    Die "$Path is owned by $owner, not by SYSTEM (S-1-5-18) or the Administrators (S-1-5-32-544): it may have been planted before this install; remove it or take ownership yourself, then run this again"
  }
}
$Created = New-Object System.Collections.Generic.List[string]   # files and directories this run created: what a rollback removes
# A file made by an elevated user is owned by that user, which Assert-Trusted refuses on the next run: the owner is the Administrators.
function Set-FileOwner([string]$Path) { Invoke-Native icacls @($Path, '/setowner', '*S-1-5-32-544') }

# A directory this script creates is protected BEFORE anything is put into it.
# The SID of NT SERVICE\<name>: SHA-1 of the upper-cased name in UTF-16LE as five little-endian words under S-1-5-80.
function Get-ServiceSid([string]$ServiceName) {
  $sha = [Security.Cryptography.SHA1]::Create()
  $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($ServiceName.ToUpperInvariant()))
  'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($hash, 4 * $_) }) -join '-')
}
# $null when every entry that GRANTS access names SYSTEM, the Administrators, CREATOR OWNER or the service's own account and every owner
# is SYSTEM, the Administrators or TrustedInstaller, or, strictly below the data or log directory, the service's own account (what the
# service writes there is owned by its virtual account; it can only read the config and program directories, so a file it owns there
# did not come from this installer); else the first offending item and SID, for the refusal message.
function Get-DaclViolation([string]$Path, [string[]]$Allowed) {
  $serviceSid = Get-ServiceSid $Name
  if (-not $Allowed) { $Allowed = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', $serviceSid) }
  $serviceRoots = @(@($DataDir, $LogDir) | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') + '\' })
  # The directory AND everything under it: a file inside that a user can read or replace makes the directory not private. A link
  # anywhere below is refused outright.
  $items = @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue)
  foreach ($item in $items) {
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "$($item.FullName) is a link" }
    $owner = (Get-Acl -LiteralPath $item.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
    $serviceOwned = ($owner -eq $serviceSid) -and @($serviceRoots | Where-Object { $item.FullName.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    if ($owner -notin $TrustedOwnerSids -and -not $serviceOwned) { return "$($item.FullName) is owned by $owner" }
    # Rules are read as SIDs, never translated from names: some well-known names (APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES on
    # C:\Program Files) cannot be translated back and the translation throws (hosted run 46722846520).
    foreach ($rule in (Get-Acl -LiteralPath $item.FullName).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
      if ($rule.AccessControlType -ne 'Allow') { continue }
      $sid = $rule.IdentityReference.Value
      if ($sid -notin $Allowed) { return "$($item.FullName) grants access to $sid" }
    }
  }
  return $null
}

# security-8-1: a directory this script creates is private from its first instant. CreateDirectoryW gets the final descriptor (owner the
# Administrators; SYSTEM and the Administrators only, protected), so no inherited grant ever applies to it and no handle opened before
# icacls ran can keep one. It fails when the path exists (the .NET overloads would return silently).
function New-PrivateDirectory([string]$Path) {
  if (-not ('ProbationDir' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class ProbationDir {
  [StructLayout(LayoutKind.Sequential)] struct SecurityAttributes { public int Length; public IntPtr Descriptor; public bool Inherit; }
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateDirectoryW(string path, ref SecurityAttributes sa);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  public static void Create(string path) {
    IntPtr sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", 1, out sd, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
    try {
      SecurityAttributes sa = new SecurityAttributes(); sa.Length = Marshal.SizeOf(sa); sa.Descriptor = sd;
      if (!CreateDirectoryW(path, ref sa)) throw new System.ComponentModel.Win32Exception();
    } finally { LocalFree(sd); }
  }
}
'@
  }
  [ProbationDir]::Create($Path)
}

# Owner the Administrators, then EVERY explicit ACE dropped (`/inheritance:r` strips only inherited ones and `/grant:r` replaces only the
# SIDs it names: service-windows run 46443406698), then SYSTEM and the Administrators only (security-6-10). Then the directory is looked at
# again: a file another account created before the DACL was final (under the old DACL, or the parent's that /reset briefly restores)
# keeps its owner, and with it its access (security-7-2).
function Set-PrivateAcl([string]$Path) {
  Invoke-Native icacls @($Path, '/setowner', '*S-1-5-32-544')
  Invoke-Native icacls @($Path, '/reset')
  Invoke-Native icacls @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
  if ($violation = Get-DaclViolation $Path) { Die "$Path changed while it was being protected ($violation): another account can create files in it or in $(Split-Path -Parent $Path); remove what it made, then run this again" }
}

# The private copy: exactly one file, owned by the Administrators, and no grant but SYSTEM and the Administrators (security-5-4, security-6-8).
function Assert-PrivateStage([string]$Dir) {
  if (@(Get-ChildItem -LiteralPath $Dir -Force).Count -ne 1) { Die "$Dir holds more than the copy of ${Binary}: another account wrote into it before it was protected; run this again" }
  if ($violation = Get-DaclViolation $Dir @('S-1-5-18', 'S-1-5-32-544')) { Die "the private copy of $Binary is not private ($violation): another account changed $Dir before it was protected; run this again`n$(& icacls $Dir (Join-Path $Dir (Split-Path -Leaf $Binary)) | Out-String)" }
}

# security-7-1, security-7-3: a stage parent is trusted only when no account but SYSTEM, the Administrators and TrustedInstaller can
# rename the stage or any directory above it (a rename needs DELETE on the entry or delete-child on its parent, whatever the entry's own
# ACL says) or list the parent itself (the stage is private from creation, so its name gives nothing; the list rule keeps it out of view),
# and none of them is a link. Inherit-only entries are skipped on purpose: they reach only new children, and the stage is created with its
# final descriptor (security-8-1). $null when that holds, else the nearest offending directory and why.
function Get-StageParentRisk([string]$Parent, [switch]$RenameOnly) {
  $rename = [int][Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership' -bor 0x10000000   # and GENERIC_ALL
  # -RenameOnly: who can rename the directory or one above it, or (on the directory itself) open it with DELETE, WRITE_DAC or WRITE_OWNER (security-9-1)
  $mask = if ($RenameOnly) { $rename } else { $rename -bor [int][Security.AccessControl.FileSystemRights]::ListDirectory -bor 0x80000000 }   # and GENERIC_READ (security-8-2)
  # -RenameOnly also passes this install's own service account: Set-ServiceAcls grants it Modify on the data and log directories, which it serves;
  # it is not another account (code-review-10-3). The stage-parent check passes only SYSTEM, the Administrators and TrustedInstaller.
  $grantees = if ($RenameOnly) { $TrustedOwnerSids + (Get-ServiceSid $Name) } else { $TrustedOwnerSids }
  for ($dir = Get-Item -LiteralPath $Parent -Force; $dir; $dir = $dir.Parent) {
    if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return "$($dir.FullName) is a link" }
    $acl = Get-Acl -LiteralPath $dir.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $TrustedOwnerSids) { return "$($dir.FullName) is owned by $owner" }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {   # as SIDs: an untranslatable name must not end the install
      if ($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
      $sid = $rule.IdentityReference.Value
      if ($sid -notin $grantees -and ([int]$rule.FileSystemRights -band $mask)) { return "$($dir.FullName) lets $sid list or rename entries" }
    }
    $mask = $rename   # above the parent only renaming matters
  }
  $null
}

# security-9-1, triage-8 card [2]: a directory another account can rename, or open with DELETE or WRITE_DAC while it still has its old ACL, can
# be replaced after this install, and the service then loads what is there. It installs today, so it is said, not refused (an accepted residual).
$script:Warned = New-Object System.Collections.Generic.HashSet[string]
function Write-ReplaceableWarning([string]$Path) {
  if (($risk = Get-StageParentRisk $Path -RenameOnly) -and $script:Warned.Add($risk)) {
    Write-Warning "$Path can be replaced by another account after this install ($risk): remove that account's delete and permission rights there (icacls), or install under a directory only SYSTEM and the Administrators control"
  }
}

function New-ProtectedDirectory([string]$Path) {
  if (Test-Path -LiteralPath $Path) {
    Assert-Trusted $Path
    Write-ReplaceableWarning $Path   # before Set-PrivateAcl replaces the old DACL this reads
    $children = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    if ($children.Count -eq 0) {
      # An empty directory is ours to take over completely: its DACL is replaced, not trusted.
      Set-PrivateAcl $Path
    } elseif ($violation = Get-DaclViolation $Path) {
      Die "$Path already holds files and its ACL grants access beyond SYSTEM, Administrators and the service account ($violation): it is not this installer's. Move it away or fix its ACL, then run this again"
    }
    return
  }
  $parent = Split-Path -Parent $Path
  if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-ProtectedDirectory $parent }
  Assert-Trusted $parent
  Write-ReplaceableWarning $parent
  New-PrivateDirectory $Path
  $Created.Add($Path)
  if ($violation = Get-DaclViolation $Path) { Die "$Path changed while it was being protected ($violation): remove what another account made in it, then run this again" }
  Assert-Trusted $Path
}

function Add-Record([string]$Line) {
  $new = -not (Test-Path -LiteralPath $Manifest)
  [IO.File]::AppendAllText($Manifest, "$Line`r`n", $Utf8)
  # A record this run starts is owned by the Administrators like every file it writes, and a failed install removes it with the rest.
  if ($new) { Set-FileOwner $Manifest; $Created.Add($Manifest) }
}
function Test-Recorded([string]$Line) { (Test-Path -LiteralPath $Manifest) -and ((Read-Text $Manifest) -split "`r?`n" -contains $Line) }

# The service account exists only once the service does, so its ACEs are added after the service is registered.
function Set-ServiceAcls {
  Invoke-Native icacls @($ConfigDir, '/grant:r', "${Account}:(OI)(CI)RX")
  foreach ($dir in @($DataDir, $LogDir)) { Invoke-Native icacls @($dir, '/grant:r', "${Account}:(OI)(CI)M") }
  # a key or certificate outside the config directory is read by the service: it must be readable by it, and by nobody else
  foreach ($file in @($TlsCert, $TlsKey)) {
    if ($file) {
      Assert-Trusted $file
      Invoke-Native icacls @($file, '/grant:r', "${Account}:R")
    }
  }
  Invoke-Native icacls @($BinDir, '/grant:r', "${Account}:(OI)(CI)RX")
}

# Run with the machine's own PATH, not the shell's: the service manager starts the service with no PATH of ours, so a library
# found only through a shim directory on the build machine would be found here and missing there.
$script:Installed = $null   # the target Install-BinaryFiles wrote: Test-Config pins and re-hashes exactly that file
function Test-Config([string]$Exe) {
  $saved = $env:PATH
  # security-9-1, security-10-1: the binary this run installed is held open while it is checked and run (nobody may write, delete or rename it
  # or a directory above it). It must still hold the verified bytes, and its directory, where Windows looks for its libraries first, must still
  # be the private bin directory, so a bin directory replaced since the install never runs elevated.
  $pin = if ($script:Installed -and $Exe -eq $script:Installed) { [IO.File]::Open($Exe, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read) } else { $null }
  try {
    if ($pin -and (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash -ne $script:StagedHash) { Die "$Exe no longer holds the verified bytes of ${Binary}: another account replaced it or a directory above it; refusing" }
    if ($pin) {
      $dir = Split-Path -Parent $Exe
      Assert-Trusted $dir
      if ($violation = Get-DaclViolation $dir) { Die "$dir, where $Exe loads its libraries from, is not private ($violation): another account replaced it or a directory above it; refusing" }
    }
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    $env:PROBATION_SERVICE_NAME = $Name   # the key-file check accepts THIS service's virtual account, whatever the service is called
    & $Exe check-config $ConfigFile
    if ($LASTEXITCODE -ne 0) { Die "$Exe rejects $ConfigFile" }
  } finally { if ($pin) { $pin.Dispose() }; $env:PATH = $saved; Remove-Item Env:\PROBATION_SERVICE_NAME -ErrorAction SilentlyContinue }
}

function New-ConfigIfAbsent {
  if (Test-Path -LiteralPath $ConfigFile) { Assert-Trusted $ConfigFile; Say "Keeping the existing $ConfigFile"; return }
  $sample = Join-Path $Res 'config.sample.toml'
  if (-not (Test-Path -LiteralPath $sample)) { Die "missing $sample" }
  $url = if ($PublicUrl) { $PublicUrl } else { 'https://localhost:' + ($Listen -replace '^.*:', '') }
  # TOML literal strings (single quotes) take a Windows path without escaping; the alphabet check above keeps quotes out.
  $text = [IO.File]::ReadAllText($sample, $Utf8)
  # [regex]::Replace with a fixed replacement text works in Windows PowerShell 5.1 as well (no `$` in a value is ever special).
  $set = { param($t, $key, $line) [regex]::Replace($t, "(?m)^$key = .*$", [Text.RegularExpressions.MatchEvaluator]{ param($m) $line }) }
  $text = & $set $text 'listen' "listen = `"$Listen`""
  $text = & $set $text 'public_url' "public_url = `"$url`""
  $text = & $set $text 'data_dir' "data_dir = '$DataDir'"
  $text = & $set $text 'blocklist_file' "blocklist_file = '$Blocklist'"
  # The decision log file rolls itself over; the operational log is the service's own bounded file in the same directory.
  $text += "`nlog_file_path = '$(Join-Path $LogDir 'decisions.ndjson')'`nlog_file_max_bytes = 104857600`n"
  if ($TlsCert) { $text += "tls_cert_path = '$TlsCert'`ntls_key_path = '$TlsKey'`n" }
  Write-Text $ConfigFile $text
  Set-FileOwner $ConfigFile
  $Created.Add($ConfigFile)
  Add-Record "file:$ConfigFile"
  Say "Created $ConfigFile (listen $Listen, public_url $url)"
}

# The release links OpenSSL into probation.exe and ships no library: Assert-PackageHashes refuses a package that holds one, and
# Install-BinaryFiles installs only the verified, staged binary (security-5-2).
function Get-PackageFiles { @($Binary) + @(Get-ChildItem -LiteralPath (Split-Path -Parent $Binary) -Filter '*.dll' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }) }
function Assert-PackageHashes {
  if (-not $Binary -or -not (Test-Path -LiteralPath $Binary)) { Die "no probation binary at '$Binary' (-Binary)" }
  $dir = Split-Path -Parent $Binary
  # The same file however it is spelled (forward slashes, `..`, a relative path): compared canonically.
  $shipped = (Test-Path -LiteralPath $Binary) -and ([IO.Path]::GetFullPath($Binary) -ieq [IO.Path]::GetFullPath((Join-Path $Here 'probation.exe')))
  # A binary named with -Binary is never the release package's binary: the strict release-package rules do not apply to it.
  $release = $shipped -and (Test-Path -LiteralPath (Join-Path $Here 'RELEASE-PACKAGE'))
  $dlls = @(Get-PackageFiles | Where-Object { $_ -ne $Binary })
  # The release links OpenSSL into probation.exe: it ships NO library. A package that carries one is not this release, and a DLL beside a
  # service executable is a planting vector, so it is refused rather than installed.
  if ($dlls.Count -gt 0) { Die "the package holds a library ($(Split-Path -Leaf $dlls[0])); the release ships none (OpenSSL is linked in): refusing" }
  # security-4-5: the binary is read ONCE, into a directory only SYSTEM and Administrators can open; the hashes, gh, cosign, the upgrade's
  # check and the install all read that copy. $Binary still names it in messages and decides $shipped and the bundle.
  # security-6-7, security-7-1, security-7-3: the stage is made in the system Temp only when Get-StageParentRisk finds that nobody else
  # can list it or rename anything in it or above it; otherwise under the bin directory, the install target, which whoever could reach
  # the copy there can already write (as install-service.sh falls back to its bin directory). StageDir is set only once New-PrivateDirectory made it,
  # so the finally never removes a directory this run did not create; directories made only for the stage are removed by the finally.
  $temp = $script:SystemTemp
  $risk = if (-not $temp) { 'SystemRoot is not set' } elseif (Test-Path -LiteralPath $temp -PathType Container) { Get-StageParentRisk $temp } else { "$temp is missing" }
  if ($risk) {
    Say "$(if ($temp) { $temp } else { 'The system Temp' }) cannot hold the private copy of $Binary ($risk): it is made under $BinDir"
    $before = $Created.Count
    New-ProtectedDirectory $BinDir
    $script:StageMadeDirs = @($Created | Select-Object -Skip $before)
    $temp = $BinDir
  }
  $stage = Join-Path $temp ("probation-stage-" + [guid]::NewGuid().ToString('N'))
  # code-review-9-5, security-10-2: on the bin-directory fallback the stage takes the first free name of s, s0 ... s9, so its copy is never longer
  # than the <BinDir>\<leaf>.new every install writes: a -BinDir that fits MAX_PATH (Windows PowerShell 5.1) for the install fits for the stage.
  # The guid name is used only when all eleven exist. Nothing is deleted here: a leftover <BinDir>\s is removed below, under the pin.
  $short = $null
  if ($risk) {
    $short = Join-Path $BinDir 's'
    $free = @(@('s') + @(0..9 | ForEach-Object { "s$_" }) | ForEach-Object { Join-Path $BinDir $_ } | Where-Object { -not (Get-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue) })
    if ($free.Count -gt 0) { $stage = $free[0] }
  }
  # security-8-1: private from creation (New-PrivateDirectory); an inherit-only grant on the parent never reaches it. StageDir is set only
  # once this run made it, so the finally never removes a directory this run did not create.
  New-PrivateDirectory $stage
  $script:StageDir = $stage
  if ($violation = Get-DaclViolation $stage @('S-1-5-18', 'S-1-5-32-544')) { Die "$stage changed while it was being protected ($violation): refusing" }
  $script:Staged = Join-Path $script:StageDir (Split-Path -Leaf $Binary)
  # CreateNew: a file another account created here before icacls ran is refused, never reused (a handle it holds keeps write access).
  $in = [IO.File]::OpenRead($Binary)
  try { $out = [IO.File]::Open($script:Staged, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None) } catch { $in.Dispose(); Die "cannot create $script:Staged ($($_.Exception.Message)): another account may have written into the private directory before it was protected; refusing" }
  try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
  # security-8-3: held open until the finally (others may read, nobody may write or delete it). While a file below them is open, NTFS refuses
  # to rename the stage or any directory above it, so the copy gh, cosign, Test-Config and the install read cannot be swapped by renaming a
  # parent another account controls (a bin directory under C:\, say), wherever the stage is. A swap before this line is refused by
  # Assert-PrivateStage (owner and grants of what is there).
  $script:StagePin = [IO.File]::Open($script:Staged, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
  Set-FileOwner $script:Staged
  # security-5-4, security-8-1: the stage is private from creation; only the one copy, owned by the Administrators with no other grant, is
  # accepted, and its hash is what the install must produce.
  Assert-PrivateStage $script:StageDir
  # security-10-2, code-review-10-4: a <BinDir>\s that a stopped run left is removed only now. The copy pinned above sits under the bin directory,
  # so nobody can rename it or a directory above it any more. The bin directory is checked again under that pin (owners, grants, no link below,
  # so no other account can turn s into a junction), and s may hold nothing but one plain file named like the binary.
  if ($short -and $stage -ne $short -and (Test-Path -LiteralPath $short -PathType Container) -and -not (Test-Reparse $short)) {
    $left = @(Get-ChildItem -LiteralPath $short -Force)
    $ours = @($left | Where-Object { -not $_.PSIsContainer -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Name -eq (Split-Path -Leaf $Binary) })
    if ($left.Count -le 1 -and $ours.Count -eq $left.Count -and -not (Get-DaclViolation $BinDir)) {
      try { foreach ($f in $ours) { [IO.File]::Delete($f.FullName) }; [IO.Directory]::Delete($short, $false); Say "Removed $short, left by an earlier run that stopped" } catch { Write-Warning "left $short in place ($($_.Exception.Message)): remove it" }
    } else { Write-Warning "left $short in place: it holds more than an earlier run's copy of $(Split-Path -Leaf $Binary), or $BinDir changed; remove it if it is not yours" }
  }
  $script:StagedHash = (Get-FileHash -LiteralPath $script:Staged -Algorithm SHA256).Hash
  if ($NoVerify) {
    Write-Warning "verification of $Binary is DISABLED (-NoVerify): its hashes, attestation and signature are NOT checked$(if ($SourceDigest) { "; the pin -SourceDigest $SourceDigest is NOT checked" })"
    return
  }
  # Verified BEFORE any file is copied. No SHA256SUMS is itself a refusal: a package that cannot say what it holds is not verified.
  $sums = Join-Path $dir 'SHA256SUMS'
  if (-not (Test-Path -LiteralPath $sums)) { Die "$dir has no SHA256SUMS, so the files cannot be verified: use a release package, or pass -NoVerify for a build you made yourself" }
  $want = @{}
  foreach ($line in (Read-Text $sums) -split "`r?`n") { if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') { $want[$Matches[2].Trim()] = $Matches[1].ToLower() } }
  foreach ($file in Get-PackageFiles) {
    $leaf = Split-Path -Leaf $file
    if (-not $want.ContainsKey($leaf)) { Die "$leaf is not listed in SHA256SUMS" }
    $read = if ($file -eq $Binary) { $script:Staged } else { $file }
    if ((Get-FileHash -LiteralPath $read -Algorithm SHA256).Hash.ToLower() -ne $want[$leaf]) { Die "$leaf does not match SHA256SUMS" }
  }
  if (-not $shipped -and -not $SourceDigest) { Say "$Binary is not the binary shipped beside this script: its provenance is not checked (pin it with -SourceDigest to verify it)"; return }
  if ($shipped -and -not $release) {
    if (-not $DevPackage) { Die "$Here has no RELEASE-PACKAGE marker, so it is not a release package and its provenance cannot be verified: pass -DevPackage to install a build you made yourself anyway (or -Binary for an arbitrary binary)" }
    Write-Warning "$Binary comes from a package that is not marked as a release (-DevPackage): it is installed without a provenance guarantee"
  }
  # Provenance, pinned to this repository and its release workflow. In a release package a missing gh, cosign or bundle REFUSES.
  $repo = if ($env:PROBATION_RELEASE_REPO) { $env:PROBATION_RELEASE_REPO } else { 'postfix/probation' }
  # The certificate identity of release.yml run for a v<semver> tag, optionally -<pre-release> and +<build> (gh and cosign both use it).
  $releaseIdentity = "^https://github\.com/" + [regex]::Escape($repo).Replace("\/", "/") + "/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"
  if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    if ($release) { Die 'this is a release package and gh is not installed, so its attestation cannot be verified: install gh, or pass -NoVerify to accept it unchecked' }
    if ($SourceDigest) { Die "-SourceDigest $SourceDigest (workflow $SignerWorkflow) pins the attestation, and gh is not installed, so the pin cannot be checked: install gh, or leave out the pin to install a dev package unverified" }
    Say "gh is not installed: the release attestation of $Binary was NOT verified"
  } else {
    # The release workflow is pinned by certificate identity to a v<semver> tag; any other workflow by --signer-workflow plus the source commit.
    # An explicit -SourceDigest is passed with either (code-review-3-1).
    if ($SignerWorkflow -ceq '.github/workflows/release.yml') {
      $pinned = "workflow $SignerWorkflow, tag v*.*.*"
      $pinArgs = @('--cert-identity-regex', $releaseIdentity)
      if ($SourceDigest) { $pinArgs += @('--source-digest', $SourceDigest); $pinned += ", source $SourceDigest" }
    } else {
      $pinned = "workflow $SignerWorkflow, source $SourceDigest"
      $pinArgs = @('--signer-workflow', "$repo/$SignerWorkflow", '--source-digest', $SourceDigest)
    }
    & gh attestation verify $script:Staged --repo $repo @pinArgs 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Die "the attestation of $Binary does not verify (gh attestation verify, pinned to $repo, $pinned); use -NoVerify only for a build you made yourself" }
    Say "Verified the attestation of $Binary ($pinned)"
  }
  $bundle = if ($CosignBundle) { $CosignBundle } elseif (Test-Path -LiteralPath "$Binary.sigstore.json") { "$Binary.sigstore.json" } elseif ($shipped) { Join-Path $Here 'probation.sigstore.json' } else { "$Binary.sigstore.json" }
  if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) {
    if ($release) { Die 'this is a release package and cosign is not installed: install cosign, or pass -NoVerify' }
    Say "cosign is not installed: the cosign signature of $Binary was NOT verified"
  } elseif (-not (Test-Path -LiteralPath $bundle)) {
    if ($release) { Die "this is a release package and its cosign bundle is missing ($bundle): download probation-<version>-<target>.sigstore.json, or pass -NoVerify" }
    Say "no cosign bundle ($bundle): the cosign signature of $Binary was NOT verified"
  } else {
    & cosign verify-blob --bundle $bundle --certificate-identity-regexp $releaseIdentity --certificate-oidc-issuer https://token.actions.githubusercontent.com $script:Staged 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Die "the cosign signature of $Binary does not verify; use -NoVerify only for a build you made yourself" }
    Say "Verified the cosign signature of $Binary"
  }
}

function Install-BinaryFiles {
  if (-not $Binary -or -not (Test-Path -LiteralPath $Binary)) { Die "no probation binary at '$Binary' (-Binary)" }
  if (-not $script:Verified) { Assert-PackageHashes; $script:Verified = $true }
  New-ProtectedDirectory $BinDir
  # Only the verified, staged binary is installed; no library can pass verification (security-5-2). It is installed as $BinPath, the file the
  # service runs and Test-Config pins, whatever -Binary is called (security-10-3).
  $target = $BinPath
  if ($Action -eq 'install' -and (Test-Path -LiteralPath $target) -and -not (Test-Recorded "file:$target") `
      -and ($script:StagedHash -ne (Get-FileHash -LiteralPath $target).Hash)) {
    Die "$target exists and was not installed by this script; use 'upgrade', or -BinDir/-Name for a second install"
  }
  $existed = Test-Path -LiteralPath $target
  $source = $script:Staged
  # Beside the target, checked, then renamed over it: a crash leaves one whole file, and bytes that are not the verified ones never reach
  # the target (security-6-9).
  Copy-Item -LiteralPath $source -Destination "$target.new" -Force
  if ((Get-FileHash -LiteralPath "$target.new" -Algorithm SHA256).Hash -ne $script:StagedHash) { Remove-Item -LiteralPath "$target.new" -Force; Die "$target.new does not hold the verified bytes of ${Binary}: refusing; $target is unchanged" }
  Move-Item -LiteralPath "$target.new" -Destination $target -Force
  if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $script:StagedHash) { Remove-Item -LiteralPath $target -Force; Die "$target does not hold the verified bytes of ${Binary}: refusing" }
  # The renamed copy is owned by the elevated user, replaced target or not.
  Set-FileOwner $target
  $script:Installed = $target
  if (-not $existed) { $Created.Add($target); Add-Record "file:$target" }
}

# The documented way to set the pre-shutdown allowance: ChangeServiceConfig2(SERVICE_CONFIG_PRESHUTDOWN_INFO).
function Set-PreshutdownTimeout([int]$Milliseconds) {
  if (-not ('ProbationScm' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class ProbationScm {
  [StructLayout(LayoutKind.Sequential)] public struct PreshutdownInfo { public uint Timeout; }
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenSCManagerW(string m, string d, uint a);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr OpenServiceW(IntPtr h, string n, uint a);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool ChangeServiceConfig2W(IntPtr s, uint level, ref PreshutdownInfo info);
  [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr h);
  public static void Set(string name, uint ms) {
    IntPtr scm = OpenSCManagerW(null, null, 0x0001);
    if (scm == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
    IntPtr svc = OpenServiceW(scm, name, 0x0002);
    if (svc == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
    PreshutdownInfo info = new PreshutdownInfo(); info.Timeout = ms;
    bool ok = ChangeServiceConfig2W(svc, 7, ref info);   // SERVICE_CONFIG_PRESHUTDOWN_INFO
    int err = Marshal.GetLastWin32Error();
    CloseServiceHandle(svc); CloseServiceHandle(scm);
    if (!ok) throw new System.ComponentModel.Win32Exception(err);
  }
}
'@
  }
  [ProbationScm]::Set($Name, [uint32]$Milliseconds)
}

# The service definition: re-applied by install and by upgrade. A failure (exit 75 after a settings push, a crash, a fatal error,
# a process that dies before reporting Running) ends the process WITHOUT `Stopped`, which the service control manager treats as a
# failure: it restarts after 5 s, 5 s, then 60 s (reset after a day). An operator's stop is reported Stopped and is not restarted
# (failureflag 0). Microsoft does not document recovery for a process that dies in START_PENDING; it is expected to take the
# same path and that is verified only on a runner (evidence lanes).
function Set-ServiceDefinition {
  Invoke-Native sc.exe @('sidtype', $Name, 'unrestricted')
  Invoke-Native sc.exe @('description', $Name, 'Filtering proxy for package registries (probation).')
  Invoke-Native sc.exe @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/60000')
  Invoke-Native sc.exe @('failureflag', $Name, '0')
  # The service's own environment names the service, for the key-file ACL check (the documented per-service Environment value).
  New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name Environment -PropertyType MultiString -Value @("PROBATION_SERVICE_NAME=$Name") -Force | Out-Null
  Set-PreshutdownTimeout 45000   # the 45 s stop allowance (the firewall drains requests for 30 s first)
}

# Registered Disabled and as the virtual account from the start: never a LocalSystem service, never one that starts before the
# ACLs are in place. Automatic only when everything has been verified.
function Register-Service {
  $command = "`"$BinPath`" service --config `"$ConfigFile`" --log-dir `"$LogDir`""
  New-Service -Name $Name -BinaryPathName $command -DisplayName 'Probation package firewall' -StartupType Disabled | Out-Null
  Add-Record "service:$Name"
  Invoke-Native sc.exe @('config', $Name, 'obj=', $Account)
  Set-ServiceDefinition
}

function Start-AndWait {
  Start-Service -Name $Name
  (Get-Service -Name $Name).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
}
# Up, and still up after a few seconds: a binary that validates its configuration and dies at bind is a failed start.
function Wait-Stays-Up {
  Start-AndWait
  for ($n = 0; $n -lt 5; $n++) { Start-Sleep -Seconds 1; if ((Get-Service -Name $Name).Status -ne 'Running') { Die "$Name stopped again within five seconds of starting" } }
}
function Stop-AndWait {
  $service = Get-ServiceOrNull
  if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service -Name $Name -Force
    (Get-Service -Name $Name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
  }
}

# ---- package-manager settings: only index/registry lines; every other line, comment and credential stays byte for byte.
# The files sit where users can pre-create them, so a reparse point is refused and the rewrite goes through a temporary file.
function Save-Preserving([string]$Path, [string]$Text) {
  if ((Test-Reparse $Path) -or (Test-Reparse (Split-Path -Parent $Path))) { Die "$Path is, or sits behind, a link: refusing to write through it" }
  $tmp = "$Path.probation-new"
  Write-Text $tmp $Text
  Move-Item -LiteralPath $tmp -Destination $Path -Force
}
function Split-Lines([string]$Text) { if ($Text) { [regex]::Split($Text, '(?<=\n)') | Where-Object { $_ -ne '' } } else { @() } }
function Set-IniValue([string]$Path, [string]$Section, [string]$Key, [string]$Value) {
  $lines = @(Split-Lines (Read-Text $Path)); $start = -1; $end = $lines.Count
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match '^\s*\[(.+?)\]\s*$') { if ($start -ge 0) { $end = $i; break }; if ($Matches[1] -eq $Section) { $start = $i } }
  }
  if ($start -lt 0) {
    if ($lines.Count -gt 0 -and -not $lines[-1].EndsWith("`n")) { $lines[-1] += "`r`n" }
    $lines += "[$Section]`r`n"; $start = $lines.Count - 1; $end = $lines.Count
  }
  for ($i = $start + 1; $i -lt $end; $i++) {
    if ($lines[$i] -match "^\s*$([regex]::Escape($Key))\s*[=:]") {
      $eol = if ($lines[$i].EndsWith("`r`n")) { "`r`n" } else { "`n" }
      $lines[$i] = "$Key = $Value$eol"; Save-Preserving $Path (-join $lines); return
    }
  }
  $lines = @($lines[0..$start]) + @("$Key = $Value`r`n") + @(if ($end -gt $start + 1) { $lines[($start + 1)..($end - 1)] }) + @(if ($end -lt $lines.Count) { $lines[$end..($lines.Count - 1)] })
  Save-Preserving $Path (-join $lines)
}
function Set-NpmValue([string]$Path, [string]$Key, [string]$Value) {
  $lines = @(Split-Lines (Read-Text $Path)); $found = $false
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match "^$([regex]::Escape($Key))=") { $eol = if ($lines[$i].EndsWith("`r`n")) { "`r`n" } else { "`n" }; $lines[$i] = "$Key=$Value$eol"; $found = $true }
  }
  if (-not $found) {
    if ($lines.Count -gt 0 -and -not $lines[-1].EndsWith("`n")) { $lines[-1] += "`r`n" }
    $lines += "$Key=$Value`r`n"
  }
  Save-Preserving $Path (-join $lines)
}
function Set-Tools {
  foreach ($toolFile in @($NpmRc, $PipIni)) { if ($toolFile -and ((Test-Reparse $toolFile) -or (Test-Reparse (Split-Path -Parent $toolFile)))) { Die "$toolFile is, or sits behind, a link: refusing to rewrite it" } }
  $scheme = if ($PublicUrl) { $PublicUrl.TrimEnd('/') } else { 'https://localhost:' + ($Listen -replace '^.*:', '') }
  $npm = Get-Command npm -ErrorAction SilentlyContinue
  if (-not $NpmRc -and $npm) { $NpmRc = (& $npm.Source config get globalconfig 2>$null) }
  if ($NpmRc -and $NpmRc -ne 'undefined') {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $NpmRc) | Out-Null
    Set-NpmValue $NpmRc 'registry' "$scheme/npm/"
    Set-NpmValue $NpmRc 'audit' 'false'
    Say "Updated $NpmRc (registry and audit only; credential entries untouched)"
  } else { Say 'No npm found: npm settings skipped' }
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $PipIni) | Out-Null
  Set-IniValue $PipIni 'global' 'index-url' "$scheme/pypi/simple/"
  Say "Updated $PipIni (index-url only)"
}

# ---- actions
if (-not (Test-Admin)) { Die 'run this from an elevated PowerShell' }

function Invoke-InstallRollback {
  Say 'The install failed: removing what this run created'
  if ((Get-ServiceOrNull) -and (Test-Recorded "service:$Name")) { try { Stop-AndWait } catch { }; & sc.exe delete $Name | Out-Null }
  for ($i = $Created.Count - 1; $i -ge 0; $i--) {
    $path = $Created[$i]
    if ((Test-Path -LiteralPath $path) -and -not (Test-Reparse $path)) { Remove-Item -LiteralPath $path -Force -Recurse -ErrorAction SilentlyContinue }
  }
}

# Set before the try: the finally reads them, and an action that never stages (uninstall, a refusal before staging) must not fail on an
# unset variable under Set-StrictMode (security-5-1).
$script:StageDir = $null; $script:StagePin = $null; $script:Staged = $null; $script:StagedHash = $null; $script:StageMadeDirs = @()
try {
switch ($Action) {
  'install' {
    if (Get-ServiceOrNull) {
      if (Test-Recorded "service:$Name") { Die "$Name is already installed here; use 'upgrade'" }
      Die "a service named $Name exists and was not installed by this script; use another -Name"
    }
    # Verified before ANY directory or file is created: a package that does not verify leaves nothing behind (a bin directory made only
    # for the stage is removed again by the finally).
    Assert-PackageHashes
    $script:Verified = $true
    try {
      # the directories first, protected, before a single file is written
      foreach ($dir in @($ConfigDir, $DataDir, $LogDir)) { New-ProtectedDirectory $dir }
      New-ConfigIfAbsent
      if (-not (Test-Path -LiteralPath $Blocklist)) {
        Copy-Item -LiteralPath (Join-Path $Res 'blocklist.sample.json') -Destination $Blocklist
        Set-FileOwner $Blocklist
        $Created.Add($Blocklist); Add-Record "file:$Blocklist"
      } else { Assert-Trusted $Blocklist; Say "Keeping the existing $Blocklist" }
      Install-BinaryFiles
      Test-Config $BinPath
      Register-Service
      Set-ServiceAcls
      if ($ConfigureTools) { Set-Tools }
      Set-Service -Name $Name -StartupType Automatic
      Say "Installed service $Name ($Account)"
      if (-not $NoStart) { Wait-Stays-Up; Say "Started $Name" }
    } catch {
      Invoke-InstallRollback
      throw
    }
  }
  'upgrade' {
    if (-not (Get-ServiceOrNull) -or -not (Test-Recorded "service:$Name")) { Die "nothing to upgrade: $Name was not installed by this script (run 'install')" }
    Assert-Trusted $ConfigFile
    if (-not (Test-Path -LiteralPath $ConfigFile)) { Die "$ConfigFile is missing; an upgrade never creates one" }
    if (-not $Binary -or -not (Test-Path -LiteralPath $Binary)) { Die "no probation binary at '$Binary' (-Binary)" }
    Assert-PackageHashes   # verified before anything is touched
    $script:Verified = $true
    Test-Config $script:Staged   # the new binary must accept the existing configuration before anything is replaced
    Stop-AndWait
    $files = @(Get-ChildItem -LiteralPath $BinDir -File | Where-Object { $_.Name -eq 'probation.exe' -or $_.Extension -eq '.dll' } | ForEach-Object { $_.FullName })
    foreach ($f in $files) { Copy-Item -LiteralPath $f -Destination "$f.prev" -Force; Set-FileOwner "$f.prev" }
    try {
      Install-BinaryFiles
      Test-Config $BinPath
      Set-ServiceDefinition   # the definition is part of the upgrade
      if ($ConfigureTools) { Set-Tools }
      if (-not $NoStart) { Wait-Stays-Up }
    } catch {
      Say 'The upgrade failed: restoring the previous files'
      try { Stop-AndWait } catch { }
      foreach ($f in $files) { if (Test-Path -LiteralPath "$f.prev") { Copy-Item -LiteralPath "$f.prev" -Destination $f -Force; Set-FileOwner $f } }
      if (-not $NoStart) { try { Start-AndWait } catch { Write-Warning 'the previous service did not start either' } }
      throw
    }
    Say "Upgraded $BinPath (previous kept as .prev); configuration, blocklist and data untouched"
  }
  'uninstall' {
    if (-not (Test-Path -LiteralPath $Manifest)) { Die "no install record at $Manifest" }
    Assert-Trusted $ConfigDir
    Stop-AndWait
    if (Get-ServiceOrNull) { Invoke-Native sc.exe @('delete', $Name) }
    # Only paths this script computes itself can ever be removed, and only if the record names them.
    $dlls = @(Get-ChildItem -LiteralPath $BinDir -Filter '*.dll' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $ours = @($BinPath) + $dlls
    $refused = $false
    foreach ($line in (Read-Text $Manifest) -split "`r?`n") {
      if ($line -notlike 'file:*') { continue }
      $path = [IO.Path]::GetFullPath($line.Substring(5))
      if ($path -eq [IO.Path]::GetFullPath($ConfigFile) -or $path -eq [IO.Path]::GetFullPath($Blocklist)) { Say "Keeping $path"; continue }
      $match = $ours | Where-Object { [IO.Path]::GetFullPath($_) -ieq $path }
      if (-not $match) { Write-Warning "the install record names $path, which this installer never creates: refusing it"; $refused = $true; continue }
      if ((Test-Reparse $path) -or (Test-Reparse (Split-Path -Parent $path))) { Write-Warning "$path is behind a reparse point: refusing it"; $refused = $true; continue }
      Remove-Item -LiteralPath $path, "$path.prev" -Force -ErrorAction SilentlyContinue
      Say "Removed $path"
    }
    Remove-Item -LiteralPath $Manifest -Force
    Say "Left in place: $ConfigDir, $DataDir and $LogDir. Delete them yourself if you mean to."
    if ($refused) { Die 'the install record named paths that were refused' }
  }
}
} finally {
  if ($script:StagePin) { $script:StagePin.Dispose(); $script:StagePin = $null }
  # Only what this run made: the one copy, then the directory, which must then be empty. Never recursive: Windows PowerShell 5.1's
  # Remove-Item -Recurse follows a junction planted inside and deletes its target's contents (security-6-7).
  if ($script:StageDir -and (Test-Path -LiteralPath $script:StageDir) -and -not (Test-Reparse $script:StageDir)) {
    try {
      if ($script:Staged -and (Test-Path -LiteralPath $script:Staged)) { [IO.File]::Delete($script:Staged) }
      [IO.Directory]::Delete($script:StageDir, $false)
    } catch { Write-Warning "left $($script:StageDir) in place: $($_.Exception.Message)" }
  }
  # A bin directory (and parents) made only for the stage: removed again when empty, deepest first, never recursively (security-7-1).
  for ($i = $script:StageMadeDirs.Count - 1; $i -ge 0; $i--) {
    $d = $script:StageMadeDirs[$i]
    if ((Test-Path -LiteralPath $d) -and -not (Test-Reparse $d) -and -not (Get-ChildItem -LiteralPath $d -Force)) {
      try { [IO.Directory]::Delete($d, $false) } catch { Write-Warning "left $d in place: $($_.Exception.Message)" }
    }
  }
}
