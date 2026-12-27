<#
Removes the HebridesCyber device agent. Run as Administrator. The settings, which
hold this device's token, stay so that installing again carries on; add
-RemoveSettings to delete them too. Then revoke the device on your dashboard.
#>
#Requires -Version 5.1
param([switch]$RemoveSettings)
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this as Administrator.' }

$taskName = 'HebridesCyber device report'
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
  if ($task.State -eq 'Running') { Stop-ScheduledTask -TaskName $taskName; Start-Sleep -Seconds 2 }
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HebridesCyberAgent'
if (Test-Path $key) { Remove-Item $key -Recurse -Force }

# Only our own files: the folder goes when nothing else is in it.
$program = Join-Path $env:ProgramFiles 'HebridesCyber'
foreach ($file in 'hebrides-agent.exe', 'THIRD-PARTY-LICENSES', 'uninstall.ps1') {
  $path = Join-Path $program $file
  if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}
if ((Test-Path -LiteralPath $program) -and -not (Get-ChildItem -LiteralPath $program -Force)) { Remove-Item -LiteralPath $program -Force }

$settings = Join-Path $env:ProgramData 'HebridesCyber'
if ($RemoveSettings) {
  foreach ($file in 'agent.json', 'agent.json.tmp') {
    $path = Join-Path $settings $file
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
  }
  if ((Test-Path -LiteralPath $settings) -and -not (Get-ChildItem -LiteralPath $settings -Force)) { Remove-Item -LiteralPath $settings -Force }
  Write-Output 'Removed, with its settings.'
} else {
  Write-Output "Removed. Its settings are still in $settings."
}
