<#
Installs or upgrades the HebridesCyber device agent. Run as Administrator, from
the folder the download was unpacked to:

  .\install.ps1 -Token hcd_...     connect this device, send a report, then one a day
  .\install.ps1                    upgrade: keeps the token, and a task you turned off

It copies the agent to Program Files, keeps its settings folder to administrators
and SYSTEM, adds the daily task and lists the agent in Installed apps. It asks no
questions and ends with an error if any step fails, so it also works from Intune
or any other deployment tool.
#>
#Requires -Version 5.1
param(
  [string]$Token,
  [string]$Server = 'https://www.hebridescyber.co.uk',
  # Leave the first report to the daily task.
  [switch]$NoReport
)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this as Administrator.' }

$taskName = 'HebridesCyber device report'
$program = Join-Path $env:ProgramFiles 'HebridesCyber'
$settings = Join-Path $env:ProgramData 'HebridesCyber'
$exe = Join-Path $program 'hebrides-agent.exe'
$config = Join-Path $settings 'agent.json'

function Invoke-Agent([string[]]$Arguments) {
  & $exe @Arguments | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "hebrides-agent $($Arguments[0]) failed (exit $LASTEXITCODE)." }
}

# Stop a report that's running, or its file can't be replaced.
$old = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
$wasOff = $old -and $old.State -eq 'Disabled'
if ($old -and $old.State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName; Start-Sleep -Seconds 2 }

New-Item -ItemType Directory -Force $program | Out-Null
foreach ($file in 'hebrides-agent.exe', 'uninstall.ps1', 'THIRD-PARTY-LICENSES') {
  $from = Join-Path $PSScriptRoot $file
  if (Test-Path -LiteralPath $from) { Copy-Item -LiteralPath $from -Destination $program -Force }
  elseif ($file -ne 'THIRD-PARTY-LICENSES') { throw "$file is missing from $PSScriptRoot. Unpack the whole download first." }
}

# The settings hold the device's token. Set who can open the folder before
# anything is written to it, and replace whatever was allowed before.
if (Test-Path -LiteralPath $settings) {
  if ((Get-Item -LiteralPath $settings -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$settings is a link, so it can't be used for the settings." }
} else {
  New-Item -ItemType Directory $settings | Out-Null
}
$sddl = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' # Administrators and SYSTEM, nobody else, nothing inherited
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm($sddl)
Set-Acl -LiteralPath $settings -AclObject $acl
if (Test-Path -LiteralPath $config) {
  $fileAcl = New-Object Security.AccessControl.FileSecurity
  $fileAcl.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)')
  Set-Acl -LiteralPath $config -AclObject $fileAcl
}

if ($Token) { Invoke-Agent @('enrol', '--token', $Token, '--server', $Server) }

$action = New-ScheduledTaskAction -Execute $exe -Argument 'report'
# Daily, with a random delay so an office doesn't report all at once.
$trigger = New-ScheduledTaskTrigger -Daily -At 10am -RandomDelay (New-TimeSpan -Hours 4)
$options = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
$system = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $options -Principal $system -Force | Out-Null
if ($wasOff) { Disable-ScheduledTask -TaskName $taskName | Out-Null }

$version = ((& $exe version) -split ' ')[1]
$uninstall = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$program\uninstall.ps1`""
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HebridesCyberAgent'
New-Item -Path $key -Force | Out-Null
$entry = @{ DisplayName = 'HebridesCyber device agent'; DisplayVersion = $version; Publisher = 'Hebrides Cyber'; DisplayIcon = $exe
  InstallLocation = $program; UninstallString = $uninstall; QuietUninstallString = $uninstall; URLInfoAbout = 'https://www.hebridescyber.co.uk' }
foreach ($name in $entry.Keys) { New-ItemProperty -Path $key -Name $name -Value $entry[$name] -PropertyType String | Out-Null }
foreach ($name in 'NoModify', 'NoRepair') { New-ItemProperty -Path $key -Name $name -Value 1 -PropertyType DWord | Out-Null }

Write-Output "Installed version $version."
if (-not (Test-Path -LiteralPath $config)) {
  Write-Output 'Not connected yet. Run install.ps1 again with -Token and the token from your dashboard.'
} elseif (-not $NoReport) {
  Write-Output 'Sending a report. Windows Update can take several minutes to answer.'
  Invoke-Agent @('report')
}
