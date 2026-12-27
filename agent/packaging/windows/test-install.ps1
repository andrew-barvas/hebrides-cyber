<#
Installs, runs, upgrades and removes the agent on THIS machine and checks what it
leaves behind. It trusts a throwaway certificate and answers as the server, so run
it only on a throwaway CI runner:

  test-install.ps1 -New <folder> -Old <folder> -Version <new version>

Each folder holds hebrides-agent.exe, install.ps1 and uninstall.ps1.
#>
#Requires -Version 5.1
param([Parameter(Mandatory)][string]$New, [Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$Version)
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'This changes the machine it runs on. Only for a CI runner.' }

$taskName = 'HebridesCyber device report'
$program = Join-Path $env:ProgramFiles 'HebridesCyber'
$settings = Join-Path $env:ProgramData 'HebridesCyber'
$config = Join-Path $settings 'agent.json'
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\HebridesCyberAgent'
$first = 'hcd_' + ('a' * 43)
$second = 'hcd_' + ('b' * 43)
$third = 'hcd_' + ('c' * 43)

function Assert([bool]$Is, [string]$What) { if (-not $Is) { throw "FAIL: $What" }; Write-Output "ok: $What" }
function Get-Access([string]$Path) {
  $acl = Get-Acl -LiteralPath $Path
  ($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique) -join ' '
}
function Invoke-Script([string]$Path, [string[]]$Arguments) {
  # As a customer or Intune runs it: a new Windows PowerShell.
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Path @Arguments | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "$Path exited $LASTEXITCODE" }
}
$onlyAdmins = 'S-1-5-18 S-1-5-32-544'

Write-Output '== a server to report to'
$cert = New-SelfSignedCertificate -DnsName localhost -CertStoreLocation Cert:\LocalMachine\My
$root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
$root.Open('ReadWrite'); $root.Add($cert); $root.Close()
# localhost may mean either address.
$addresses = '0.0.0.0:8443', '[::]:8443'
foreach ($a in $addresses) {
  netsh http add sslcert ipport=$a certhash=$($cert.Thumbprint) appid='{6f1a7c1e-6f0b-4c0e-9d53-6a1d1f0c9b11}' | Out-Host
  if ($LASTEXITCODE -ne 0) { throw 'could not bind the certificate' }
}
$log = Join-Path $env:RUNNER_TEMP 'reports'
New-Item -ItemType Directory -Force $log | Out-Null
$job = Start-Job -ArgumentList $log, $second, $third {
  param($log, $second, $third)
  $listener = New-Object Net.HttpListener
  $listener.Prefixes.Add('https://localhost:8443/')
  $listener.Start()
  for ($n = 1; ; $n++) {
    $c = $listener.GetContext()
    $body = (New-Object IO.StreamReader($c.Request.InputStream, [Text.Encoding]::UTF8)).ReadToEnd()
    $next = if ($n -eq 1) { $second } else { $third }
    $answer = [Text.Encoding]::UTF8.GetBytes("{`"device_id`":`"d`",`"patch_status`":`"unknown`",`"summary`":`"Received.`",`"new_token`":`"$next`"}")
    $c.Response.ContentType = 'application/json'
    $c.Response.OutputStream.Write($answer, 0, $answer.Length)
    $c.Response.Close()
    @{ auth = $c.Request.Headers['Authorization']; path = $c.Request.Url.AbsolutePath; body = $body } | ConvertTo-Json | Set-Content "$log\$n.tmp" -Encoding utf8
    Rename-Item "$log\$n.tmp" "$n.json"
  }
}

try {
  Write-Output '== first install, before it is connected'
  # Somebody else made the settings folder first, open to everyone.
  New-Item -ItemType Directory -Force $settings | Out-Null
  icacls $settings /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
  Invoke-Script "$Old\install.ps1"
  Assert ((Get-Access $settings) -eq $onlyAdmins) 'only administrators and SYSTEM can open the settings folder'
  Assert (-not (Test-Path $config)) 'no settings until it is connected'

  Write-Output '== upgrade, connect and report'
  Invoke-Script "$New\install.ps1" @('-Token', $first, '-Server', 'https://localhost:8443')
  Assert ((Get-ItemProperty $key).DisplayVersion -eq $Version) "Installed apps shows version $Version"
  Assert (Test-Path "$log\1.json") 'the first report arrived'
  $report = Get-Content "$log\1.json" -Raw | ConvertFrom-Json
  $body = $report.body | ConvertFrom-Json
  Assert ($report.auth -eq "Bearer $first" -and $report.path -eq '/api/agent/inventory') 'with its token, to the right place'
  Assert ($body.os.family -eq 'windows' -and $body.agent_version -eq $Version) 'from this Windows machine and this version'
  Assert ($body.software_checked -and $body.software.Count -gt 0) "listing $($body.software.Count) installed programs"
  Write-Output "   pending updates read: $($body.pending_updates_checked); notes: $($body.errors -join '; ')"
  Assert ((Get-Content $config -Raw | ConvertFrom-Json).token -eq $second) 'it saved its renewed token'
  Assert ((Get-Access $config) -eq $onlyAdmins) 'which only administrators and SYSTEM can read'

  Write-Output '== the daily task'
  $task = Get-ScheduledTask -TaskName $taskName
  Assert ($task.Principal.UserId -eq 'SYSTEM' -and $task.State -eq 'Ready') 'is on, and runs as SYSTEM'
  Start-ScheduledTask -TaskName $taskName
  $until = (Get-Date).AddMinutes(25)
  while (-not (Test-Path "$log\2.json") -and (Get-Date) -lt $until) { Start-Sleep -Seconds 5 }
  Assert (Test-Path "$log\2.json") 'sends a report by itself'
  Assert ((Get-Content "$log\2.json" -Raw | ConvertFrom-Json).auth -eq "Bearer $second") 'with the renewed token'
  while ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running' -and (Get-Date) -lt $until) { Start-Sleep -Seconds 1 }
  Assert ((Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult -eq 0) 'and finishes cleanly'
  Assert ((Get-Content $config -Raw | ConvertFrom-Json).token -eq $third) 'and SYSTEM can save the next token'
  Assert ((Get-Access $config) -eq $onlyAdmins) 'still readable only by administrators and SYSTEM'

  Write-Output '== an upgrade keeps the token, and a task the administrator turned off'
  Disable-ScheduledTask -TaskName $taskName | Out-Null
  Invoke-Script "$New\install.ps1" @('-NoReport')
  Assert ((Get-ScheduledTask -TaskName $taskName).State -eq 'Disabled') 'the task is still off'
  Assert ((Get-Content $config -Raw | ConvertFrom-Json).token -eq $third) 'the token is still there'

  Write-Output '== remove'
  Invoke-Script "$program\uninstall.ps1"
  Assert (-not (Test-Path $program) -and -not (Test-Path $key)) 'program and Installed apps entry gone'
  Assert (-not (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) 'task gone'
  Assert (Test-Path $config) 'settings kept'
  Invoke-Script "$New\uninstall.ps1" @('-RemoveSettings')
  Assert (-not (Test-Path $settings)) 'settings gone when asked'
  Write-Output '== all good'
} finally {
  Receive-Job $job -ErrorAction Continue
  Stop-Job $job
  foreach ($a in $addresses) { netsh http delete sslcert ipport=$a | Out-Null }
}
