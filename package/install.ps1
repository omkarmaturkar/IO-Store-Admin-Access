<#
  IO Store laptop package: install or update. Windows PowerShell 5.1, as SYSTEM (Intune) or as administrator.

  Intune (Win32 app), install command:
      powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
  By hand, in PowerShell opened as administrator, in this folder:
      powershell -ExecutionPolicy Bypass -File .\install.ps1
  No code: the laptop joins the server by itself (below, 8).

  What it does:
    1. Checks the package (its SHA-256) and every file in it (the fingerprint list).
    2. Stops the "IO Store Agent" service and the IO Store app if an older version runs.
    3. Puts the program in C:\Program Files\IO Store (its own Python; nothing else needs to be installed).
    4. Keeps a protected copy of the package in C:\ProgramData\IOStore\Package (SYSTEM and Administrators
       only): the watchdog repairs the program from it.
    5. Sets up the "IO Store Agent" service (SYSTEM, starts automatically, restarts by itself when it fails).
    6. Sets up the watchdog task (every 5 minutes and at start-up; people may start it with "Repair").
    7. Puts IO Store in the Start menu, on the desktop and at sign-in for everyone.
    8. Joins the laptop to the server when it has not joined yet: the agent signs the server's challenge with
       the laptop's Windows device certificate (Microsoft Entra ID), the server checks it with Microsoft, and the
       laptop joins at once. A laptop that can't prove it waits in the panel (Devices, Waiting to join) until IT
       allows it. A laptop that cannot reach the server now (outside the office network) joins by itself later.
       An update keeps the registration.
    9. Starts the service and checks that the agent answers.

  Exit code 0: installed or updated. 1: not done (an update that fails goes back to the version before).
  Log: C:\ProgramData\IOStore\Package\install.log
#>
param(
    [string]$Server = ''
)

# Intune runs install commands as a 32-bit process: run again as 64-bit PowerShell
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Server) { $again += @('-Server', $Server) }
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
if (-not (Test-Path -LiteralPath $lib)) { Write-Host ("FAIL  {0} is missing from the package folder." -f $lib) -ForegroundColor Red; exit 1 }
. $lib -LoadOnly
$script:IOEcho = $true

$lock = $null
$old = $null
$stage = Join-Path $IOS.PackageDir 'staging'
try {
    # ------------------------------------------------------------ the package and its folders
    Protect-IOFolder $IOS.Root
    Protect-IOFolder $IOS.PackageDir -Tree
    Protect-IOFolder $IOS.WatchDir -Tree
    $script:IOLogFile = Join-Path $IOS.PackageDir 'install.log'
    Write-IOLog ('---- install.ps1 from {0}, as {1}' -f $Here, [Security.Principal.WindowsIdentity]::GetCurrent().Name)

    $zips = @(Get-ChildItem -LiteralPath $Here -Filter 'IOStore-*.zip' -File)
    if ($zips.Count -ne 1) { throw ("the package folder must hold exactly one IOStore-<version>.zip (found {0})" -f $zips.Count) }
    $zip = $zips[0].FullName
    $sumFile = $zip + '.sha256'
    if (-not (Test-Path -LiteralPath $sumFile)) { throw ("{0} is missing" -f (Split-Path -Leaf $sumFile)) }
    $want = (([System.IO.File]::ReadAllText($sumFile).Trim()) -split '\s+')[0].ToLowerInvariant()
    $zipHash = Get-IOHash $zip
    if ($zipHash -ne $want) { throw 'the package is damaged (its SHA-256 is not the one it was built with)' }
    Write-IOLog ('Package {0} checked (SHA-256 {1})' -f (Split-Path -Leaf $zip), $zipHash) 'OK'

    $lock = Lock-IOPackage 600
    if (-not $lock) { throw 'another install or repair did not finish within 10 minutes' }

    Expand-IOPackage $zip $stage
    $manifest = Read-IOManifest (Join-Path $stage 'MANIFEST.sha256')
    $bad = @(Test-IOProgram $stage $manifest)
    if ($bad.Count) { throw ("the package does not unpack correctly: {0} problem(s), first: {1}" -f $bad.Count, $bad[0]) }
    if ((Get-IOHash (Join-Path $stage 'watchdog\IOStore-Watchdog.ps1')) -ne (Get-IOHash $lib)) {
        throw 'IOStore-Watchdog.ps1 next to install.ps1 is not the one in the package'
    }
    $info = [System.IO.File]::ReadAllText((Join-Path $stage 'package.json')) | ConvertFrom-Json
    $version = [string]$info.version
    if (-not $Server) { $Server = [string]$info.server_url }
    Write-IOLog ('IO Store {0} for {1}: {2} files checked' -f $version, $Server, $manifest.Count) 'OK'

    # ------------------------------------------------------------ the program
    $old = Get-IOReg
    if ($old) { Write-IOLog ('Updating IO Store {0} to {1}' -f $old.Version, $version) }
    $installDir = $IOS.InstallDir
    Stop-IOProgram $installDir
    $null = Copy-IOProgram $stage $installDir       # robocopy, then each file that still differs by itself (rc.41)
    $left = @(Test-IOProgram $installDir $manifest)
    if ($left.Count) { throw ("the program could not be put in place: {0} problem(s), first: {1}" -f $left.Count, $left[0]) }
    Write-IOLog ('Program in {0}' -f $installDir) 'OK'

    # the protected copy the watchdog repairs from (the watchdog itself is put in place at the end)
    $keepZip = Join-Path $IOS.PackageDir ('IOStore-{0}.zip' -f $version)
    $keepManifest = Join-Path $IOS.PackageDir ('MANIFEST-{0}.sha256' -f $version)
    $keepWatchdog = Join-Path $IOS.PackageDir 'IOStore-Watchdog.ps1'
    if ($zip -ne $keepZip) { Copy-Item -LiteralPath $zip -Destination $keepZip -Force }
    Copy-Item -LiteralPath (Join-Path $stage 'MANIFEST.sha256') -Destination $keepManifest -Force
    foreach ($f in @($keepZip, $keepManifest)) { $null = Invoke-IONative 'icacls.exe' @($f, '/reset', '/C', '/Q') }
    if ((Get-IOHash $keepZip) -ne $zipHash) { throw 'the protected copy of the package could not be made' }

    # ------------------------------------------------------------ registry (what the watchdog and Intune read)
    if (-not (Test-Path -LiteralPath $IOS.RegKey)) { New-Item -Path $IOS.RegKey -Force | Out-Null }
    $values = [ordered]@{
        InstallDir = $installDir; DataDir = $IOS.DataDir; PackageZip = $keepZip; PackageSha256 = $zipHash
        ManifestPath = $keepManifest; ManifestSha256 = (Get-IOHash $keepManifest)
        WatchdogPath = $keepWatchdog; Server = $Server; InstalledUtc = (Get-IOUtcNow)
    }
    foreach ($k in $values.Keys) { Set-ItemProperty -Path $IOS.RegKey -Name $k -Value ([string]$values[$k]) -Type String }
    Set-ItemProperty -Path $IOS.RegKey -Name 'Broken' -Value 0 -Type DWord

    # Windows' event log knows the service's messages
    $pyd = Get-ChildItem -LiteralPath (Join-Path $installDir 'python\Lib\site-packages\win32') -Filter 'servicemanager*.pyd' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pyd) {
        if (-not (Test-Path -LiteralPath $IOS.EventKey)) { New-Item -Path $IOS.EventKey -Force | Out-Null }
        Set-ItemProperty -Path $IOS.EventKey -Name 'EventMessageFile' -Value $pyd.FullName -Type ExpandString
        Set-ItemProperty -Path $IOS.EventKey -Name 'TypesSupported' -Value 7 -Type DWord
    }

    # ------------------------------------------------------------ service, registration, watchdog, app
    $done = @(Set-IOService $installDir)
    $null = Invoke-IONative 'sc.exe' @('sdset', $IOS.Service, $IOS.ServiceSddl)
    Write-IOLog ('Service {0}: {1}' -f $IOS.Display, $(if ($done.Count) { $done -join ', ' } else { 'already set up' })) 'OK'

    if (-not (Test-Path -LiteralPath $IOS.DataDir)) { New-Item -ItemType Directory -Path $IOS.DataDir -Force | Out-Null }
    $agentJson = Join-Path $IOS.DataDir 'agent.json'
    $registered = $false
    if (Test-Path -LiteralPath $agentJson) {
        try {
            $cfg = [System.IO.File]::ReadAllText($agentJson) | ConvertFrom-Json
            $registered = [bool]$cfg.device_id
            if ($registered) {
                Write-IOLog ('Already registered as {0} (number {1}) with {2}' -f $cfg.name, $cfg.device_id, $cfg.server_url) 'OK'
                if ($cfg.server_url -ne $Server) { Write-IOLog ('It reports to {0}, not to {1}: the registration is kept' -f $cfg.server_url, $Server) 'WARN' }
            }
        } catch { $registered = $false }
    }
    if (-not $registered) {
        # the agent joins this server as soon as it reaches it (its Windows device proof, or IT allows it)
        Write-IOJson (Join-Path $IOS.DataDir 'enroll.json') ([ordered]@{ server = $Server })
        Write-IOLog ('The agent joins {0} by itself (Windows device proof)' -f $Server) 'OK'
    }

    Set-IOTask $keepWatchdog
    Write-IOLog ('Watchdog task {0}{1}: every 5 minutes and at start-up' -f $IOS.TaskPath, $IOS.TaskName) 'OK'

    try { Set-IOApp $installDir; Write-IOLog 'IO Store app in the Start menu, on the desktop and at sign-in' 'OK' }
    catch { Write-IOLog $_.Exception.Message 'WARN' }

    if (-not (Start-IOService)) { throw 'the service does not start' }
    $h = Wait-IOHealth $IOS.DataDir 120
    if (-not $h) { throw 'the agent does not answer (no health.json from the service within 2 minutes)' }
    if ([string]$h.version -ne $version) { throw ('the agent answers with version {0}, not {1}' -f $h.version, $version) }
    Write-IOLog ('Agent {0} runs as the service (process {1})' -f $h.version, $h.pid) 'OK'
    if (-not $registered) {
        $end = (Get-Date).AddSeconds(45)
        while ((Get-Date) -lt $end -and -not (Test-Path -LiteralPath $agentJson)) { Start-Sleep -Seconds 3 }
        if (Test-Path -LiteralPath $agentJson) { Write-IOLog 'Joined the server' 'OK' }
        else {
            $j = Join-Path $IOS.DataDir 'join.json'
            if (Test-Path -LiteralPath $j) { Write-IOLog 'Waiting for IT to allow this laptop (admin panel: Devices, Waiting to join)' 'WARN' }
            else { Write-IOLog 'Not joined yet (the server is not reachable now?): the agent keeps trying by itself' 'WARN' }
        }
    }

    # ------------------------------------------------------------ tidy up
    Get-ChildItem -LiteralPath $IOS.PackageDir -File | Where-Object {
        ($_.Name -like 'IOStore-*.zip' -and $_.FullName -ne $keepZip) -or ($_.Name -like 'MANIFEST-*.sha256' -and $_.FullName -ne $keepManifest)
    } | Remove-Item -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    # the new watchdog, and the version last: Intune's check looks for both
    Copy-Item -LiteralPath $lib -Destination $keepWatchdog -Force
    $null = Invoke-IONative 'icacls.exe' @($keepWatchdog, '/reset', '/C', '/Q')
    Set-ItemProperty -Path $IOS.RegKey -Name 'WatchdogSha256' -Value (Get-IOHash $keepWatchdog) -Type String
    Set-ItemProperty -Path $IOS.RegKey -Name 'Version' -Value $version -Type String
    $lock.Dispose(); $lock = $null
    Write-IOLog ('IO Store {0} installed' -f $version) 'OK'
    exit 0
} catch {
    Write-IOLog ('Install failed: {0}' -f $_.Exception.Message) 'FAIL'
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    if ($old) {
        # back to the version before: its registry values again (its package copy is kept until the end), then
        # the watchdog puts its files back, sets up its service and starts it
        try {
            foreach ($k in @('InstallDir', 'DataDir', 'PackageZip', 'PackageSha256', 'ManifestPath', 'ManifestSha256',
                             'WatchdogPath', 'WatchdogSha256', 'Server', 'InstalledUtc')) {
                if ($null -ne $old.$k) { Set-ItemProperty -Path $IOS.RegKey -Name $k -Value ([string]$old.$k) -Type String }
            }
            Write-IOLog ('Going back to IO Store {0}' -f $old.Version) 'WARN'
            if ((Invoke-IOWatchdog -Full) -eq 0) { Write-IOLog ('IO Store {0} runs again' -f $old.Version) 'OK' }
        } catch { Write-IOLog ('Going back failed: {0}' -f $_.Exception.Message) 'FAIL' }
    }
    exit 1
} finally {
    if ($lock) { $lock.Dispose() }
}
