# Install or update the hawkbell sensor and register it as an osquery extension.
# Fleet script for Windows (runs as SYSTEM); safe to run again.
# UNTESTED on Windows hardware in this release (deploy/fleet/VERIFIED.md).
# Set the URL and SHA-256 of each build below (deploy/fleet/README.md). A
# value may name a Fleet custom variable; gitops then requires it set, even
# in a comment. $Tier must match the agent options: 'extension' (tier 3) or
# 'atc' (tier 2, ATC agent options). Fleet passes no environment: edit the
# default; $env:HAWKBELL_TIER is for runs by hand.
$ErrorActionPreference = 'Stop'
$Builds = @{
  'amd64' = @{ Url = 'https://downloads.example.com/hawkbell/0.1.0/hawkbell_windows_amd64.exe'; Sha256 = 'REPLACE_WITH_SHA256' }
  'arm64' = @{ Url = 'https://downloads.example.com/hawkbell/0.1.0/hawkbell_windows_arm64.exe'; Sha256 = 'REPLACE_WITH_SHA256' }
}
$Tier = if ($env:HAWKBELL_TIER) { $env:HAWKBELL_TIER } else { 'extension' }
if ($Tier -notin @('extension', 'atc')) { throw 'HAWKBELL_TIER must be extension or atc' }

$Name   = 'hawkbell'
$Dir    = Join-Path $env:ProgramFiles 'hawkbell'
$Exe    = Join-Path $Dir 'hawkbell.exe'
$Ext    = Join-Path $Dir 'hawkbell.ext.exe'
$Data   = Join-Path $env:ProgramData 'hawkbell'
$Config = Join-Path $Data 'hawkbell.yaml'
# osquery's default autoload file, never orbit's (orbit rewrites it). When
# orbit's is not empty (Fleet's extensions agent option), osquery reads
# only that one and hawkbell would never load.
$Load   = Join-Path $env:ProgramFiles 'osquery\extensions.load'
$OrbitLoad = Join-Path $env:ProgramFiles 'Orbit\extensions.load'
if ($Tier -eq 'extension' -and (Test-Path $OrbitLoad) -and (Get-Item -Force $OrbitLoad).Length -gt 0) {
  throw "orbit loads osquery extensions from $OrbitLoad (Fleet's extensions agent option), so osquery ignores $Load. Deliver hawkbell through that agent option, or use the atc tier with the ATC agent options."
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run as SYSTEM or an administrator' }

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$build = $Builds[$arch]
if ($build.Sha256 -notmatch '^[0-9a-fA-F]{64}$') { throw "no valid SHA-256 configured for windows_$arch" }

# Native tools fail only through their exit code. No argument has quotes
# (5.1 does not escape them): the service command line goes through CIM.
function Invoke-Native([string]$Tool, [string[]]$ArgList) {
  $ErrorActionPreference = 'Continue'
  $out = & $Tool @ArgList 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "$Tool $($ArgList -join ' ') failed with exit code $LASTEXITCODE. $out" }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('hawkbell-' + [guid]::NewGuid().ToString('N') + '.exe')
$stopped = $false
try {
  if ($env:HAWKBELL_SRC) { Copy-Item -Path $env:HAWKBELL_SRC -Destination $tmp }
  else {
    if ($build.Url -notmatch '^https://') { throw "not an HTTPS URL: $($build.Url)" }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri $build.Url -OutFile $tmp
  }
  $got = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToLowerInvariant()
  if ($got -ne $build.Sha256.ToLowerInvariant()) { throw "SHA-256 mismatch for $($build.Url): got $got" }

  # A user can create the data directory first and, as owner, change its
  # ACL later: what SYSTEM, Administrators or we don't own is moved aside.
  foreach ($p in @($Data, $Config, (Join-Path $Data 'disabled'))) {
    $i = Get-Item -Force -LiteralPath $p -ErrorAction SilentlyContinue
    if (-not $i) { continue }
    $o = if ($i.Attributes -notmatch 'Reparse') { try { (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { 'unreadable' } }
    if ($o -notin 'S-1-5-18', 'S-1-5-32-544', $principal.Identity.User.Value) {
      $q = "$p.untrusted-" + [guid]::NewGuid().ToString('N')
      Move-Item -Force -LiteralPath $p -Destination $q
      Write-Warning "$p owned by ${o}: moved to $q"
    }
  }

  # SYSTEM and Administrators full control, nobody else; Users run hooks.
  foreach ($d in @($Dir, $Data)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    Invoke-Native icacls.exe @($d, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
  }
  Invoke-Native icacls.exe @($Dir, '/grant:r', '*S-1-5-32-545:(OI)(CI)RX')
  # Users list the data directory itself and read hawkbell.yaml.
  Invoke-Native icacls.exe @($Data, '/grant:r', '*S-1-5-32-545:RX')

  function Same($a, $b) {
    (Test-Path $b) -and ((Get-FileHash -Algorithm SHA256 $a).Hash -eq (Get-FileHash -Algorithm SHA256 $b).Hash)
  }
  $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
  Remove-Item -Force -ErrorAction SilentlyContinue -Path "$Exe.old*", "$Ext.old*"
  if (-not (Same $tmp $Exe)) {
    # A running image (service, hook) can be renamed, not overwritten.
    Copy-Item -Force -Path $tmp -Destination "$Exe.new"
    if ($svc) {
      $stopped = $svc.Status -ne 'Stopped'
      Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
      if ((Get-Service -Name $Name).Status -ne 'Stopped') { throw "the $Name service did not stop" }
    }
    $old = "$Exe.old" + [guid]::NewGuid().ToString('N')
    if (Test-Path $Exe) { Move-Item -Force -Path $Exe -Destination $old }
    try { Move-Item -Force -Path "$Exe.new" -Destination $Exe }
    catch { Move-Item -Force -ErrorAction SilentlyContinue -Path $old -Destination $Exe; throw }
    Remove-Item -Force -ErrorAction SilentlyContinue -Path "$Exe.old*"
  }
  if (-not (Test-Path $Config)) {
    & $Exe export config --out $Config | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "could not write $Config" }
  }
  if (Test-Path $Config) { Invoke-Native icacls.exe @($Config, '/grant:r', '*S-1-5-32-545:R') }

  $bin = '"' + $Exe + '" run --config "' + $Config + '"'
  $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
  $def = $cim -and $cim.PathName -ne $bin
  if (-not $cim) {
    New-Service -Name $Name -BinaryPathName $bin -StartupType Automatic -DisplayName 'hawkbell AI agent detection sensor' -Description 'Detects risky AI coding agent activity and reports sensor health.' | Out-Null
  } elseif ($def) {
    $r = Invoke-CimMethod -InputObject $cim -MethodName Change -Arguments @{ PathName = $bin }
    if ($r.ReturnValue -ne 0) { throw "could not set the $Name service command line (Win32_Service.Change returned $($r.ReturnValue))" }
  }
  Invoke-Native sc.exe @('config', $Name, 'start=', 'delayed-auto')
  Invoke-Native sc.exe @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/5000')
  if ((Get-Service -Name $Name).Status -ne 'Running') { Start-Service -Name $Name } elseif ($def) { Restart-Service -Name $Name -Force }

  # Hooks of an earlier release, with their options; system: Codex's tier.
  & $Exe hooks install --only-installed --scope managed
  if ($LASTEXITCODE -ne 0) { Write-Warning 'managed hooks not refreshed' }
  & $Exe hooks install --only-installed --scope system
  if ($LASTEXITCODE -ne 0) { Write-Warning 'system hooks not refreshed' }

  # A copy osquery still runs keeps its name.
  $Old = "$Ext.old"; if (Test-Path $Old) { $Old += [guid]::NewGuid().ToString('N') }
  $restart = $false
  $lines = @()
  # One byte per character keeps other lines' bytes; UTF-16 is decoded.
  $L1 = [Text.Encoding]::GetEncoding(28591)
  if (Test-Path $Load) {
    $b = [IO.File]::ReadAllBytes($Load)
    $t = if ($b.Length -gt 1 -and $b[0] + $b[1] -eq 509) { [IO.File]::ReadAllText($Load) } else { $L1.GetString($b) -replace '^\xEF\xBB\xBF' }
    $lines = @($t -split "`r?`n" | Where-Object { $_ -ne '' })
  }
  if ($Tier -eq 'extension') {
    if (-not (Same $Exe $Ext)) {
      # The .old goes after the restart below.
      if (Test-Path $Ext) { Move-Item -Force -Path $Ext -Destination $Old }
      Copy-Item -Force -Path $Exe -Destination $Ext
      $restart = $true
    }
    if ($lines -notcontains $Ext) {
      New-Item -ItemType Directory -Force -Path (Split-Path $Load) | Out-Null
      [IO.File]::WriteAllLines($Load, [string[]](@($lines) + $Ext), $L1)
      $restart = $true
    }
  } else {
    # No extension copy in tier 2: deleted now or after the restart.
    if (Test-Path $Ext) { Move-Item -Force -ErrorAction SilentlyContinue -Path $Ext -Destination $Old }
    Remove-Item -Force -ErrorAction SilentlyContinue -Path "$Ext.old*"
    if ($lines -contains $Ext) {
      [IO.File]::WriteAllLines($Load, [string[]]@($lines | Where-Object { $_ -ne $Ext }), $L1)
      $restart = $true
    }
  }

  # Detached and delayed: orbit runs this script and must get its result.
  if ($restart) {
    $osq = if (Get-Service -Name 'Fleet osquery' -ErrorAction SilentlyContinue) { 'Fleet osquery' } else { 'osqueryd' }
    $cmd = "Start-Sleep -Seconds 10; Restart-Service -Name '$osq' -Force; Start-Sleep -Seconds 5; Remove-Item -Force -ErrorAction SilentlyContinue -Path '$Ext.old*'"
    Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-Command', $cmd)
    Write-Output "osquery ($osq) restarts in 10 s"
  }
  Write-Output "hawkbell installed at $Exe (tier $Tier)"
} finally {
  Remove-Item -Force -ErrorAction SilentlyContinue -Path $tmp
  # Whatever failed after the stop, the sensor runs again.
  if ($stopped -and (Get-Service -Name $Name).Status -ne 'Running') { Start-Service -Name $Name -ErrorAction SilentlyContinue }
}
