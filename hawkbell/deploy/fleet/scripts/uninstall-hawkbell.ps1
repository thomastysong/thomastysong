# Remove the hawkbell sensor and its osquery extension registration.
# Fleet script for Windows (runs as SYSTEM); safe to run again.
# UNTESTED on Windows hardware in this release (deploy/fleet/VERIFIED.md).
# Keeps configuration and data unless $env:HAWKBELL_PURGE = '1'.
$ErrorActionPreference = 'Stop'
$Name = 'hawkbell'
$Dir  = Join-Path $env:ProgramFiles 'hawkbell'
$Ext  = Join-Path $Dir 'hawkbell.ext.exe'
$Data = Join-Path $env:ProgramData 'hawkbell'
$Load = Join-Path $env:ProgramFiles 'osquery\extensions.load'

# While the binary exists: no agent keeps calling it (fail-closed entries
# would block tool calls), as packaging/windows/install-service.ps1 does.
$Exe = Join-Path $Dir 'hawkbell.exe'
# system: Codex's machine tier, written by hooks install --scope system.
if (Test-Path $Exe) {
  & $Exe hooks uninstall --scope managed | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning 'managed hook entries not removed' }
  & $Exe hooks uninstall --scope system | Out-Null
  if ($LASTEXITCODE -ne 0) { Write-Warning 'system hook entries not removed' }
}

# sc.exe reports failure only through its exit code. No 2>&1: under
# 'Stop', Windows PowerShell 5.1 turns redirected stderr into an error.
# What cannot be removed is collected in $left and fails the script at the
# end, after everything else was done, so that a second run can finish.
$left = @()
if (Get-Service -Name $Name -ErrorAction SilentlyContinue) {
  Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
  if ((Get-Service -Name $Name).Status -ne 'Stopped') { $left += "the $Name service (it did not stop and runs until the host restarts)" }
  $out = & sc.exe delete $Name | Out-String
  if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $Name failed with exit code $LASTEXITCODE. $out" }
}

$restart = $false
# osquery's autoload file is shared: other lines keep their bytes (read and
# written one byte per character); a UTF-16 file, which osquery cannot read,
# is decoded first.
$L1 = [Text.Encoding]::GetEncoding(28591)
if (Test-Path $Load) {
  $b = [IO.File]::ReadAllBytes($Load)
  $t = if ($b.Length -gt 1 -and $b[0] + $b[1] -eq 509) { [IO.File]::ReadAllText($Load) } else { $L1.GetString($b) -replace '^\xEF\xBB\xBF' }
  $lines = @($t -split "`r?`n" | Where-Object { $_ -ne '' })
  if ($lines -contains $Ext) {
    [IO.File]::WriteAllLines($Load, [string[]]@($lines | Where-Object { $_ -ne $Ext }), $L1)
    $restart = $true
  }
}
$purge = $env:HAWKBELL_PURGE -eq '1'
if ($restart) {
  # osquery holds the extension (and, through it, state.db) until it
  # restarts; do it detached so this script reports first. The files go
  # after the restart, where this script cannot check them.
  $osq = if (Get-Service -Name 'Fleet osquery' -ErrorAction SilentlyContinue) { 'Fleet osquery' } else { 'osqueryd' }
  $rm = "'$Dir'"; if ($purge) { $rm += ", '$Data'" }
  $cmd = "Start-Sleep -Seconds 10; Restart-Service -Name '$osq' -Force; Start-Sleep -Seconds 5; Remove-Item -Force -Recurse -ErrorAction SilentlyContinue -Path $rm"
  Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-Command', $cmd)
  Write-Output "osquery ($osq) restarts in 10 s"
} else {
  # A hook call that still runs the binary holds it for a moment.
  foreach ($i in 1..3) {
    Remove-Item -Force -Recurse -ErrorAction SilentlyContinue -Path $Dir
    if (-not (Test-Path $Dir)) { break }
    Start-Sleep -Seconds 1
  }
  if (Test-Path $Dir) { $left += $Dir }
}
if ($purge) {
  Remove-Item -Force -Recurse -ErrorAction SilentlyContinue -Path $Data
  if (-not $restart -and (Test-Path $Data)) { $left += $Data }
}
if ($left) { throw "hawkbell is not fully removed; still there: $($left -join ', '). Run this script again." }
if ($restart) { Write-Output "hawkbell unregistered; $rm go after the osquery restart" } else { Write-Output 'hawkbell removed' }
