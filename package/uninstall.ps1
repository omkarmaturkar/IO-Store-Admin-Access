<#
  IO Store laptop package: uninstall. Windows PowerShell 5.1, as SYSTEM (Intune) or as administrator.

  Intune (Win32 app), uninstall command:
      powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
  By hand, in PowerShell opened as administrator, in this folder:
      powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 [-RemoveData]

  Removes the watchdog task, the "IO Store Agent" service, the IO Store app (Start menu, desktop, sign-in),
  the program (C:\Program Files\IO Store), the protected package copy and the registry key.
  The agent's folder (C:\ProgramData\IOStore\Agent: this laptop's registration and key) is kept, so a new
  install reports as the same laptop. -RemoveData removes it too (the laptop must then be registered again).
  Admin time still running is not ended by the uninstall: end it in the panel first.
  Before the program is removed, the IO Store server is told (rc.50), so the panel shows the laptop as without
  IO Store at once. Without -RemoveData the laptop comes back by itself when IO Store is installed again.

  Exit code 0: removed. 1: something could not be removed (see the lines, and
  C:\ProgramData\IOStore\Watchdog\uninstall.log).
#>
param([switch]$RemoveData)

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($RemoveData) { $again += '-RemoveData' }
    & $ps64 @again
    exit $LASTEXITCODE
}

$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $PSCommandPath
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'FAIL  Run this as administrator (Intune runs it as SYSTEM).' -ForegroundColor Red
    exit 1
}
$lib = Join-Path $Here 'IOStore-Watchdog.ps1'
if (-not (Test-Path -LiteralPath $lib)) { $lib = Join-Path $env:ProgramData 'IOStore\Package\IOStore-Watchdog.ps1' }
if (-not (Test-Path -LiteralPath $lib)) { Write-Host 'FAIL  IOStore-Watchdog.ps1 is missing next to uninstall.ps1.' -ForegroundColor Red; exit 1 }
. $lib -LoadOnly
$script:IOEcho = $true
if (Test-Path -LiteralPath $IOS.WatchDir) { $script:IOLogFile = Join-Path $IOS.WatchDir 'uninstall.log' }
Write-IOLog ('---- uninstall.ps1 as {0}' -f [Security.Principal.WindowsIdentity]::GetCurrent().Name)

$problems = New-Object System.Collections.Generic.List[string]
function Step([string]$Name, [scriptblock]$Do) {
    try { & $Do; Write-IOLog $Name 'OK' }
    catch { $problems.Add($Name); Write-IOLog ('{0}: {1}' -f $Name, $_.Exception.Message) 'FAIL' }
}

$lock = $null
if (Test-Path -LiteralPath $IOS.PackageDir) { $lock = Lock-IOPackage 300 }
$reg = Get-IOReg
$installDir = if ($reg -and $reg.InstallDir) { [string]$reg.InstallDir } else { $IOS.InstallDir }

Step 'Watchdog task removed' {
    $t = Get-ScheduledTask -TaskPath $IOS.TaskPath -TaskName $IOS.TaskName -ErrorAction SilentlyContinue
    if ($t) { Unregister-ScheduledTask -TaskPath $IOS.TaskPath -TaskName $IOS.TaskName -Confirm:$false }
    # the second clean-up of admin time (the agent makes it while admin time runs)
    $b = Get-ScheduledTask -TaskPath $IOS.TaskPath -TaskName 'AdminTimeEnd' -ErrorAction SilentlyContinue
    if ($b) { Unregister-ScheduledTask -TaskPath $IOS.TaskPath -TaskName 'AdminTimeEnd' -Confirm:$false }
    # rc.51: the one-time task of IO Store's own update (the agent makes it and removes it)
    $u = Get-ScheduledTask -TaskPath $IOS.TaskPath -TaskName 'IO Store Update' -ErrorAction SilentlyContinue
    if ($u) { Unregister-ScheduledTask -TaskPath $IOS.TaskPath -TaskName 'IO Store Update' -Confirm:$false }
    try {
        $sched = New-Object -ComObject 'Schedule.Service'
        $sched.Connect()
        $root = $sched.GetFolder('\')
        $folder = $root.GetFolder($IOS.TaskPath.Trim('\'))
        if ($folder.GetTasks(1).Count -eq 0 -and $folder.GetFolders(0).Count -eq 0) { $root.DeleteFolder($IOS.TaskPath.Trim('\'), 0) }
    } catch { }
}
Step 'Service stopped and removed, IO Store programs ended' {
    Stop-IOProgram $installDir
    if (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue) {
        $r = Invoke-IONative 'sc.exe' @('delete', $IOS.Service)
        for ($i = 0; $i -lt 20 -and (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
        if (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue) { throw ("the service is still there: {0}" -f $r.Text) }
    }
}
# rc.50: the server is told before the program goes (the agent's "goodbye", signed with this laptop's key); the
# service is already stopped, so nothing reports after it. Never a reason for the uninstall to fail.
try {
    $py = Join-Path $installDir 'python\python.exe'
    $how = if ($RemoveData) { 'uninstall_data' } else { 'uninstall' }
    if (-not (Test-Path -LiteralPath $py)) {
        Write-IOLog 'The IO Store server was not told: the IO Store Python is missing' 'WARN'
    } else {
        $r = Invoke-IONative $py @('-B', '-m', 'iostore_agent.cli', 'goodbye', '--how', $how)
        $answer = $null
        try { if ($r.Text -match '(\{.*"result".*\})') { $answer = $Matches[1] | ConvertFrom-Json } } catch { }
        if ($answer -and $answer.result -in @('told', 'already', 'not_registered')) {
            Write-IOLog ('IO Store server: {0}' -f $answer.message) 'OK'
        } elseif ($answer) {
            Write-IOLog ('The IO Store server was not told: {0}' -f $answer.message) 'WARN'
        } else {
            Write-IOLog 'The IO Store server was not told: this IO Store version has no goodbye (older than rc.50)' 'WARN'
        }
    }
} catch {
    Write-IOLog ('The IO Store server was not told: {0}' -f $_.Exception.Message) 'WARN'
}

Step 'IO Store app removed from the Start menu, the desktop and sign-in' {
    $py = Join-Path $installDir 'python\python.exe'
    if (Test-Path -LiteralPath $py) { $null = Invoke-IONative $py @('-B', '-m', 'iostore_app.install', 'remove') }
    # also without the program (and only ours: the value is taken away only when it starts IO Store)
    $run = $null
    try { $run = (Get-ItemProperty -Path $IOS.RunKey -Name 'IOStore' -ErrorAction Stop).IOStore } catch { }
    if ($run -and $run -like ('*' + $installDir + '*')) { Remove-ItemProperty -Path $IOS.RunKey -Name 'IOStore' -ErrorAction SilentlyContinue }
    foreach ($lnk in @($IOS.StartLink, (Join-Path $env:PUBLIC 'Desktop\IO Store.lnk'))) {
        if (Test-Path -LiteralPath $lnk) {
            $target = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk).TargetPath
            if ($target -like ($installDir + '*')) { Remove-Item -LiteralPath $lnk -Force }
        }
    }
}
Step 'Event log entry removed' {
    if (Test-Path -LiteralPath $IOS.EventKey) { Remove-Item -LiteralPath $IOS.EventKey -Recurse -Force }
}
Step ('Program removed ({0})' -f $installDir) {
    for ($i = 0; $i -lt 5 -and (Test-Path -LiteralPath $installDir); $i++) {
        try { Remove-Item -LiteralPath $installDir -Recurse -Force } catch { Start-Sleep -Seconds 2 }
    }
    if (Test-Path -LiteralPath $installDir) { throw 'some files are still in use' }
}
Step 'Registry key removed' {
    if (Test-Path -LiteralPath $IOS.RegKey) { Remove-Item -LiteralPath $IOS.RegKey -Recurse -Force }
}
if ($lock) { $lock.Dispose(); $lock = $null }
Step 'IO Store update files removed' {
    $upd = Join-Path $IOS.Root 'Update'
    if (Test-Path -LiteralPath $upd) { Remove-Item -LiteralPath $upd -Recurse -Force }
}
Step 'Protected package copy removed' {
    if (Test-Path -LiteralPath $IOS.PackageDir) { Remove-Item -LiteralPath $IOS.PackageDir -Recurse -Force }
}
if ($RemoveData) {
    $script:IOLogFile = $null
    Step 'Agent folder removed (registration and key)' {
        foreach ($d in @($IOS.DataDir, $IOS.WatchDir)) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
        if ((Test-Path -LiteralPath $IOS.Root) -and -not (Get-ChildItem -LiteralPath $IOS.Root -Force)) { Remove-Item -LiteralPath $IOS.Root -Force }
    }
} else {
    Write-IOLog ('Kept: {0} (this laptop''s registration; -RemoveData removes it)' -f $IOS.DataDir)
}

if ($problems.Count) {
    Write-IOLog ('Not everything could be removed: {0}' -f ($problems -join '; ')) 'FAIL'
    exit 1
}
Write-IOLog 'IO Store removed' 'OK'
exit 0
