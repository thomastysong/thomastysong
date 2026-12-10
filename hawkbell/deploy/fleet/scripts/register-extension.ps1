# Post-install script for the hawkbell msi in Fleet (Premium software
# deployment): register the installed binary as an osquery extension in
# osquery's default extensions.load (never orbit's) and restart osquery
# detached so the install reports first.
# UNTESTED on Windows hardware in this release (deploy/fleet/VERIFIED.md).
$ErrorActionPreference = 'Stop'
$Dir  = Join-Path $env:ProgramFiles 'hawkbell'
$Exe  = Join-Path $Dir 'hawkbell.exe'
$Ext  = Join-Path $Dir 'hawkbell.ext.exe'
$Load = Join-Path $env:ProgramFiles 'osquery\extensions.load'
if (-not (Test-Path $Exe)) { throw "hawkbell binary missing at $Exe" }
# When orbit's own autoload file is not empty (Fleet manages extensions on
# this host), orbit starts osquery with --extensions_autoload pointing at it
# and osquery ignores $Load. Fail, so Fleet reports why (and rolls back).
$OrbitLoad = Join-Path $env:ProgramFiles 'Orbit\extensions.load'
if ((Test-Path $OrbitLoad) -and (Get-Item -Force $OrbitLoad).Length -gt 0) {
  throw "orbit loads osquery extensions from $OrbitLoad (Fleet's extensions agent option), so osquery ignores $Load. Deliver hawkbell through that agent option, or deploy tier 2 (ATC) without this script."
}
$restart = $false
# A running copy can be renamed, not overwritten or deleted. An earlier .old
# that osquery still runs (its restart never happened) keeps its name.
Remove-Item -Force -ErrorAction SilentlyContinue -Path "$Ext.old*"
$Old = "$Ext.old"; if (Test-Path $Old) { $Old += [guid]::NewGuid().ToString('N') }
if (-not (Test-Path $Ext) -or (Get-FileHash $Exe).Hash -ne (Get-FileHash $Ext).Hash) {
  if (Test-Path $Ext) { Move-Item -Force -Path $Ext -Destination $Old }
  Copy-Item -Force -Path $Exe -Destination $Ext
  $restart = $true
}
$lines = @()
# osquery's autoload file is shared: other lines keep their bytes (read and
# written one byte per character); a UTF-16 file, which osquery cannot read,
# is decoded first.
$L1 = [Text.Encoding]::GetEncoding(28591)
if (Test-Path $Load) {
  $b = [IO.File]::ReadAllBytes($Load)
  $t = if ($b.Length -gt 1 -and $b[0] + $b[1] -eq 509) { [IO.File]::ReadAllText($Load) } else { $L1.GetString($b) -replace '^\xEF\xBB\xBF' }
  $lines = @($t -split "`r?`n" | Where-Object { $_ -ne '' })
}
if ($lines -notcontains $Ext) {
  New-Item -ItemType Directory -Force -Path (Split-Path $Load) | Out-Null
  [IO.File]::WriteAllLines($Load, [string[]](@($lines) + $Ext), $L1)
  $restart = $true
}
if ($restart) {
  $osq = if (Get-Service -Name 'Fleet osquery' -ErrorAction SilentlyContinue) { 'Fleet osquery' } else { 'osqueryd' }
  $cmd = "Start-Sleep -Seconds 10; Restart-Service -Name '$osq' -Force; Start-Sleep -Seconds 5; Remove-Item -Force -ErrorAction SilentlyContinue -Path '$Ext.old*'"
  Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile', '-Command', $cmd)
  Write-Output "osquery ($osq) restarts in 10 s to load $Ext"
}
