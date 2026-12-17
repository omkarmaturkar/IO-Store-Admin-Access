<#
  IO Store laptop package: Intune detection rule (custom script) for version __VERSION__.
  In Intune: Detection rules > Use a custom detection script > this file; "Run script as 32-bit process on
  64-bit clients": No; "Enforce script signature check": No.

  Installed (a line of output and exit code 0) when: HKLM\SOFTWARE\IOStore says version __VERSION__ and not Broken,
  the "IO Store Agent" service and the watchdog task exist, the program's Python is there, and the protected
  package copy and the watchdog are unchanged. Anything else: no output, so Intune installs the package
  (again). A stopped service or changed program files are not checked here: the watchdog repairs those
  within 5 minutes; it sets Broken when it cannot.
#>
$ErrorActionPreference = 'SilentlyContinue'
$want = '__VERSION__'

function Get-Sha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try { return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant() }
        finally { $fs.Dispose() }
    } catch { return '' } finally { $sha.Dispose() }
}

$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$key = $hklm.OpenSubKey('SOFTWARE\IOStore')
if (-not $key) { exit 0 }
$version = [string]$key.GetValue('Version', '')
$broken = [int]$key.GetValue('Broken', 0)
$installDir = [string]$key.GetValue('InstallDir', '')
$zip = [string]$key.GetValue('PackageZip', '')
$zipSum = [string]$key.GetValue('PackageSha256', '')
$watchdog = [string]$key.GetValue('WatchdogPath', '')
$watchdogSum = [string]$key.GetValue('WatchdogSha256', '')
$key.Close()

if ($version -ne $want -or $broken -eq 1 -or -not $installDir) { exit 0 }
if (-not (Get-Service -Name 'IOStoreAgent')) { exit 0 }
if (-not (Test-Path -LiteralPath (Join-Path $installDir 'python\python.exe'))) { exit 0 }
if (-not $zipSum -or (Get-Sha256 $zip) -ne $zipSum) { exit 0 }
if (-not $watchdogSum -or (Get-Sha256 $watchdog) -ne $watchdogSum) { exit 0 }
if (-not (Get-ScheduledTask -TaskPath '\IO Store\' -TaskName 'IO Store Watchdog')) { exit 0 }

Write-Output ('IO Store {0} is installed' -f $version)
exit 0
