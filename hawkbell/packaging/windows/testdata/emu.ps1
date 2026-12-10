# Stand-ins for the Windows-only parts of hawkbell's PowerShell scripts, so
# that packaging/winscripts_test.go can run the scripts themselves under
# PowerShell 7 on Linux or macOS. It is the profile of every pwsh the test
# starts; the script under test is the -File script, as Fleet starts it.
#
# Real: the PowerShell engine, the file cmdlets (behind the lock rule below),
# native command invocation and $LASTEXITCODE (icacls.exe and sc.exe are
# native.sh; hawkbell.exe is a shell script).
# Emulated: the service manager cmdlets, Win32_Service through CIM,
# Start-Process (records the command line in $EMU_ROOT/pending), the
# administrator check, Get-Acl (the owner only), and the Windows rule that a
# running image or an open file can be renamed but not deleted or
# overwritten, and that a directory holding one cannot be renamed (the paths
# listed in $EMU_ROOT/locks as kind:path). Nothing here has run on Windows.
$global:Emu = $env:EMU_ROOT

function global:Emu-Log([string]$m) { [IO.File]::AppendAllText("$global:Emu/calls.log", $m + "`n") }
function global:Emu-Full([string]$p) { [IO.Path]::GetFullPath(($p -replace '\\', '/')) }
function global:Emu-Svc([string]$n) { "$global:Emu/svc/$n" }
function global:Emu-Get([string]$n, [string]$k) {
  $f = "$(Emu-Svc $n)/$k"
  if ([IO.File]::Exists($f)) { [IO.File]::ReadAllText($f) } else { '' }
}
function global:Emu-Set([string]$n, [string]$k, [string]$v) { [IO.File]::WriteAllText("$(Emu-Svc $n)/$k", $v) }
function global:Emu-Locks {
  $f = "$global:Emu/locks"
  if ([IO.File]::Exists($f)) { @([IO.File]::ReadAllLines($f) | Where-Object { $_ }) } else { @() }
}
function global:Emu-SetLocks($l) { [IO.File]::WriteAllLines("$global:Emu/locks", [string[]]@($l)) }
function global:Emu-Locked { @(Emu-Locks | ForEach-Object { $_.Substring($_.IndexOf(':') + 1) }) }
# The image a service command line names: its first, quoted, word.
function global:Emu-Image([string]$c) {
  if ($c -match '^"([^"]+)"') { Emu-Full $Matches[1] } else { Emu-Full ($c -split ' ')[0] }
}

# The administrator check: [Security.Principal.Windows*] are Windows only.
# The account running the script: EMU_USER_SID, or an administrator's SID.
class EmuSid { [string]$Value; EmuSid([string]$v) { $this.Value = $v } }
class EmuIdentity {
  [EmuSid]$User
  EmuIdentity() { $this.User = [EmuSid]::new($(if ($env:EMU_USER_SID) { $env:EMU_USER_SID } else { 'S-1-5-21-1000-2000-3000-500' })) }
  static [EmuIdentity] GetCurrent() { return [EmuIdentity]::new() }
}
enum EmuRole { Administrator = 544 }
class EmuPrincipal {
  [EmuIdentity]$Identity
  EmuPrincipal([EmuIdentity]$i) { $this.Identity = $i }
  [bool] IsInRole([EmuRole]$r) { return $env:EMU_ADMIN -ne '0' }
}
$ta = [psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')
$ta::Add('Security.Principal.WindowsIdentity', [EmuIdentity])
$ta::Add('Security.Principal.WindowsPrincipal', [EmuPrincipal])
$ta::Add('Security.Principal.WindowsBuiltInRole', [EmuRole])

# --- service manager ---------------------------------------------------------
function global:Get-Service {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$Name)
  if (Test-Path -LiteralPath (Emu-Svc $Name)) { [pscustomobject]@{ Name = $Name; Status = (Emu-Get $Name status) } }
  else { Write-Error "Cannot find any service with service name '$Name'." }
}
function global:Stop-Service {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, [switch]$Force)
  if (-not (Test-Path -LiteralPath (Emu-Svc $Name))) { Write-Error "Cannot find any service with service name '$Name'."; return }
  if ($env:EMU_STOP_FAILS -eq $Name) { Emu-Log "Stop-Service $Name FAILS"; Write-Error "Service '$Name' cannot be stopped."; return }
  Emu-Log "Stop-Service $Name"
  Emu-Set $Name status 'Stopped'
  $img = Emu-Image (Emu-Get $Name path)
  Emu-SetLocks @(Emu-Locks | Where-Object { $_ -ne "svc:$img" })
}
function global:Start-Service {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$Name)
  if (-not (Test-Path -LiteralPath (Emu-Svc $Name))) { Write-Error "Cannot find any service with service name '$Name'."; return }
  $img = Emu-Image (Emu-Get $Name path)
  if (-not (Test-Path -LiteralPath $img)) { Emu-Log "Start-Service $Name FAILS (no image)"; Write-Error "Service '$Name' cannot be started: $img is missing."; return }
  if ($env:EMU_START_FAILS -eq $Name) { Emu-Log "Start-Service $Name FAILS"; Write-Error "Service '$Name' cannot be started."; return }
  Emu-Log "Start-Service $Name"
  Emu-Set $Name status 'Running'
  Emu-SetLocks @(@(Emu-Locks | Where-Object { $_ -ne "svc:$img" }) + "svc:$img")
}
function global:Restart-Service {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, [switch]$Force)
  if (-not (Test-Path -LiteralPath (Emu-Svc $Name))) { Emu-Log "Restart-Service $Name (no such service)"; Write-Error "Cannot find any service with service name '$Name'."; return }
  Emu-Log "Restart-Service $Name"
  if ($Name -in 'osqueryd', 'Fleet osquery') {
    # osquery lets go of every extension and runs what its autoload file names now.
    $l = @(Emu-Locks | Where-Object { $_ -notlike 'ext:*' })
    $load = Join-Path $env:ProgramFiles 'osquery/extensions.load'
    if (Test-Path -LiteralPath $load) {
      foreach ($e in [IO.File]::ReadAllLines($load)) { if ($e -and (Test-Path -LiteralPath $e)) { $l += "ext:$(Emu-Full $e)" } }
    }
    Emu-SetLocks $l
  }
  Emu-Set $Name status 'Running'
}
function global:New-Service {
  [CmdletBinding()] param([string]$Name, [string]$BinaryPathName, [string]$StartupType, [string]$DisplayName, [string]$Description)
  Emu-Log "New-Service $Name <$BinaryPathName>"
  [void][IO.Directory]::CreateDirectory((Emu-Svc $Name))
  Emu-Set $Name status 'Stopped'
  Emu-Set $Name path $BinaryPathName
  Emu-Set $Name start $StartupType
  [pscustomobject]@{ Name = $Name; Status = 'Stopped' }
}
function global:Get-CimInstance {
  [CmdletBinding()] param([string]$ClassName, [string]$Filter)
  if ($ClassName -ne 'Win32_Service' -or $Filter -notmatch "^Name='([^']+)'$") { throw "emu: unsupported Get-CimInstance $ClassName $Filter" }
  $n = $Matches[1]
  if (Test-Path -LiteralPath (Emu-Svc $n)) { [pscustomobject]@{ Name = $n; PathName = (Emu-Get $n path) } }
}
function global:Invoke-CimMethod {
  [CmdletBinding()] param($InputObject, [string]$MethodName, [hashtable]$Arguments)
  Emu-Log "Invoke-CimMethod $($InputObject.Name).$MethodName <$($Arguments.PathName)>"
  Emu-Set $InputObject.Name path $Arguments.PathName
  [pscustomobject]@{ ReturnValue = 0 }
}
# Start-Process -WindowStyle is Windows only. The command line is recorded
# the way Windows PowerShell 5.1 builds it: the arguments joined by spaces.
function global:Start-Process {
  [CmdletBinding()] param([string]$FilePath, [string]$WindowStyle, [string[]]$ArgumentList)
  $line = "$FilePath $($ArgumentList -join ' ')"
  Emu-Log "Start-Process $line"
  [IO.File]::AppendAllText("$global:Emu/pending", $line + "`n")
}
# No network: installs come from HAWKBELL_SRC.
function global:Invoke-WebRequest {
  [CmdletBinding()] param([switch]$UseBasicParsing, [string]$Uri, [string]$OutFile)
  Emu-Log "Invoke-WebRequest $Uri"
  throw "emu: no network in this test ($Uri)"
}
if ($env:EMU_NOSLEEP -eq '1') {
  function global:Start-Sleep { [CmdletBinding()] param([int]$Seconds, [int]$Milliseconds) Emu-Log "Start-Sleep $Seconds" }
}

# --- ownership -----------------------------------------------------------------
# A planted item carries its Windows owner as a marker: a directory in a file
# .emu-owner inside it, a file in a first line "# emu-owner: <SID>". Anything
# else is owned by Administrators, as what an elevated installer creates.
# The value DENIED makes Get-Acl fail, as a DACL without READ_CONTROL does.
function global:Get-Acl {
  [CmdletBinding()] param([string]$LiteralPath, [string]$Path)
  $p = if ($LiteralPath) { $LiteralPath } else { $Path }
  $o = 'S-1-5-32-544'
  if (Test-Path -LiteralPath $p -PathType Container) {
    $m = Join-Path $p '.emu-owner'
    if (Test-Path -LiteralPath $m) { $o = ([IO.File]::ReadAllText($m)).Trim() }
  } elseif (Test-Path -LiteralPath $p) {
    $first = [IO.File]::ReadAllText($p) -split "`n" | Select-Object -First 1
    if ($first -match '^# emu-owner: (\S+)') { $o = $Matches[1] }
  }
  Emu-Log "Get-Acl $p -> $o"
  if ($o -eq 'DENIED') { throw [UnauthorizedAccessException]::new('Attempted to perform an unauthorized operation.') }
  $a = [pscustomobject]@{ Path = $p; Sid = $o }
  $a | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { param($t) [pscustomobject]@{ Value = $this.Sid } }
  $a
}

# --- running images and open files ---------------------------------------------
function global:Remove-Item {
  [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [string[]]$LiteralPath, [switch]$Force, [switch]$Recurse)
  $all = @(foreach ($p in @($Path | Where-Object { $_ })) {
      if ([WildcardPattern]::ContainsWildcardCharacters($p)) { Microsoft.PowerShell.Management\Get-Item -Path $p -Force -ErrorAction SilentlyContinue | ForEach-Object FullName } else { $p }
    }) + @($LiteralPath | Where-Object { $_ })
  foreach ($p in $all) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Error "Cannot find path '$p' because it does not exist."; continue }
    $f = Emu-Full $p
    $l = Emu-Locked
    if ($l -contains $f -or ($Recurse -and @($l | Where-Object { $_.StartsWith("$f/") }).Count -gt 0)) {
      if ($Recurse) {
        Get-ChildItem -LiteralPath $p -Recurse -File -Force | Where-Object { $l -notcontains $_.FullName } |
          ForEach-Object { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $_.FullName -Force }
      }
      Emu-Log "Remove-Item $p DENIED"
      Write-Error "Cannot remove item ${p}: Access to the path is denied."
      continue
    }
    Emu-Log "Remove-Item $p"
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $p -Force:$Force -Recurse:$Recurse
  }
}
function global:Copy-Item {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$Path, [Parameter(Position = 1)][string]$Destination, [switch]$Force)
  if ((Emu-Locked) -contains (Emu-Full $Destination)) {
    Emu-Log "Copy-Item $Path -> $Destination DENIED"
    Write-Error "The process cannot access the file '$Destination' because it is being used by another process."
    return
  }
  Emu-Log "Copy-Item $Path -> $Destination"
  Microsoft.PowerShell.Management\Copy-Item -LiteralPath $Path -Destination $Destination -Force:$Force
}
function global:Move-Item {
  [CmdletBinding()] param([string]$Path, [string]$LiteralPath, [string]$Destination, [switch]$Force)
  if ($LiteralPath) { $Path = $LiteralPath }
  $s = Emu-Full $Path
  $d = Emu-Full $Destination
  $l = Emu-Locked
  if ($l -contains $d -or @($l | Where-Object { $_.StartsWith("$s/") }).Count -gt 0) {
    Emu-Log "Move-Item $Path -> $Destination DENIED"
    Write-Error "Cannot move '$Path' to '$Destination': the file is in use."
    return
  }
  Emu-Log "Move-Item $Path -> $Destination"
  Microsoft.PowerShell.Management\Move-Item -LiteralPath $Path -Destination $Destination -Force:$Force
  # A renamed running image stays locked under its new name.
  Emu-SetLocks @(Emu-Locks | ForEach-Object { $i = $_.IndexOf(':'); if ($_.Substring($i + 1) -eq $s) { $_.Substring(0, $i + 1) + $d } else { $_ } })
}
