<#
  IO Store watchdog (laptop package). Windows PowerShell 5.1, runs as SYSTEM.

  The scheduled task "\IO Store\IO Store Watchdog" runs it every 5 minutes and 2 minutes after start-up.
  Everyone signed in may start that task (the "Repair" button in the IO Store app does); it still runs as
  SYSTEM and does only what is written here.

  What it checks, and repairs:
    1. The program (C:\Program Files\IO Store): every file against the package's fingerprints (the main
       files every time; all files every 6 hours, or when the service is not running). Changed, missing or
       added files are put right from the protected copy of the package (C:\ProgramData\IOStore\Package).
    2. The "IO Store Agent" service: there and set up right (runs the packaged Python as SYSTEM, starts
       automatically, restarts after 5 s / 30 s / 60 s when it fails). Missing or changed: set up again.
    3. The service runs. Not running: started (when it does not start, the files are checked fully first).
    4. The agent answers: health.json written in the last 3 minutes by the running process. Not: restarted.
    5. The IO Store app is in the Start menu and starts at sign-in.

  Each repair is written to watchdog.json in the agent's folder; the agent reports it to IT (activity log;
  Teams only when a repair fails or a laptop keeps needing repairs). When it cannot repair the laptop 3 times
  in a row, it sets Broken=1 in HKLM\SOFTWARE\IOStore: Intune's check then fails and Intune installs IO Store
  again. Broken goes back to 0 by itself once everything is right.

  Log: C:\ProgramData\IOStore\Watchdog\watchdog.log

  install.ps1 and uninstall.ps1 use the functions here (dot-sourced with -LoadOnly).
  By hand (PowerShell as administrator):  powershell -ExecutionPolicy Bypass -File <this file> -Full -Echo
#>
param([switch]$LoadOnly, [switch]$Full, [switch]$Echo)

$ErrorActionPreference = 'Stop'

$ProgramFilesDir = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
$IOS = @{
    Service     = 'IOStoreAgent'
    Display     = 'IO Store Agent'
    Description = 'Info Origin IO Store: reports this laptop''s health to IT, installs apps from the IO Store and gives admin time approved by IT. Repairs itself; the IO Store watchdog checks it every 5 minutes.'
    RegKey      = 'HKLM:\SOFTWARE\IOStore'
    Root        = Join-Path $env:ProgramData 'IOStore'
    PackageDir  = Join-Path $env:ProgramData 'IOStore\Package'
    WatchDir    = Join-Path $env:ProgramData 'IOStore\Watchdog'
    DataDir     = Join-Path $env:ProgramData 'IOStore\Agent'
    InstallDir  = Join-Path $ProgramFilesDir 'IO Store'
    TaskPath    = '\IO Store\'
    TaskName    = 'IO Store Watchdog'
    RunKey      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    StartLink   = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\IO Store.lnk'
    EventKey    = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\IOStoreAgent'
    # the service's own permissions: SYSTEM and Administrators manage it; people signed in may only look
    ServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
    # the watchdog task: SYSTEM and Administrators manage it; everyone signed in may start it (Repair button)
    TaskSddl    = 'D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)'
    HealthLimit = 180
    FailLimit   = 3
}
# checked every 5 minutes (the rest every 6 hours): Python, the search path, the agent, the app, package.json
$IOQuickFiles = '^(python\\[^\\]+\.(exe|dll|_pth)|package\.json|agent\\iostore_agent\\[^\\]+\.py|app\\IOStore\.pyw|app\\iostore_app\\[^\\]+\.py|watchdog\\IOStore-Watchdog\.ps1)$'
# files a running Python may add by itself: never a problem
# not program files: Python's caches, pywin32's, the fingerprints, and an older file moved aside while in use (rc.46)
$IOIgnoreExtra = '(\\__pycache__\\|\\win32com\\gen_py\\|^MANIFEST\.sha256$|\.ioold$)'
$IOTimeFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"

if (-not (Get-Variable -Name IOLogFile -Scope Script -ErrorAction SilentlyContinue)) { $script:IOLogFile = $null }
if (-not (Get-Variable -Name IOEcho -Scope Script -ErrorAction SilentlyContinue)) { $script:IOEcho = $false }

# ------------------------------------------------------------------------------------------------ basics
function Write-IOLog([string]$Text, [string]$Level = 'INFO') {
    $line = '{0} {1,-5} {2}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Level, $Text
    if ($script:IOLogFile) {
        try {
            $dir = Split-Path -Parent $script:IOLogFile
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            if ((Test-Path -LiteralPath $script:IOLogFile) -and (Get-Item -LiteralPath $script:IOLogFile).Length -gt 1MB) {
                Move-Item -LiteralPath $script:IOLogFile -Destination ($script:IOLogFile + '.1') -Force
            }
            [System.IO.File]::AppendAllText($script:IOLogFile, $line + "`r`n")
        } catch { }
    }
    if ($script:IOEcho) {
        $color = switch ($Level) { 'FAIL' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
        Write-Host $line -ForegroundColor $color
    }
}

# A program's output and exit code, without PowerShell turning its error lines into errors
function Invoke-IONative([string]$Exe, [string[]]$Arguments) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    return [pscustomobject]@{ Code = $code; Text = ((@($out) -join ' ') -replace '\s+', ' ').Trim() }
}

function Get-IOHash([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
                                     ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try { return ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant() }
        finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}

function Get-IOUtcNow { return (Get-Date).ToUniversalTime().ToString($IOTimeFormat, [Globalization.CultureInfo]::InvariantCulture) }

function ConvertTo-IOTime($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    try {
        return [datetime]::ParseExact([string]$Value, $IOTimeFormat, [Globalization.CultureInfo]::InvariantCulture,
            ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal))
    } catch { return [datetime]::MinValue }
}

function Write-IOJson([string]$Path, $Data) {
    $tmp = $Path + '.tmp'
    [System.IO.File]::WriteAllText($tmp, ($Data | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

# Only one of install, uninstall and the watchdog works at a time (the lock is let go if the process ends)
function Lock-IOPackage([int]$Seconds) {
    if (-not (Test-Path -LiteralPath $IOS.PackageDir)) { New-Item -ItemType Directory -Path $IOS.PackageDir -Force | Out-Null }
    $path = Join-Path $IOS.PackageDir 'busy.lock'
    $end = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        try {
            return [System.IO.File]::Open($path, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite,
                                          [System.IO.FileShare]::None)
        } catch {
            if ((Get-Date) -ge $end) { return $null }
            Start-Sleep -Seconds 2
        }
    }
}

# SYSTEM and Administrators only, owned by Administrators; -Tree: also everything inside
function Protect-IOFolder([string]$Path, [switch]$Tree) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
    $t = @(); if ($Tree) { $t = @('/T') }
    $null = Invoke-IONative 'icacls.exe' (@($Path, '/setowner', '*S-1-5-32-544') + $t + @('/C', '/Q'))
    $null = Invoke-IONative 'icacls.exe' (@($Path, '/reset') + $t + @('/C', '/Q'))
    $r = Invoke-IONative 'icacls.exe' @($Path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/C', '/Q')
    if ($r.Code -ne 0) { throw ("could not limit access to {0}: {1}" -f $Path, $r.Text) }
}

# ------------------------------------------------------------------------------------------------ registry
function Get-IOReg {
    try { $k = Get-ItemProperty -Path $IOS.RegKey -ErrorAction Stop } catch { return $null }
    if (-not $k.Version -or -not $k.InstallDir -or -not $k.PackageZip) { return $null }
    return $k
}

function Set-IOBroken([int]$Value) {
    if (Test-Path -LiteralPath $IOS.RegKey) {
        Set-ItemProperty -Path $IOS.RegKey -Name 'Broken' -Value $Value -Type DWord
    }
}

# ------------------------------------------------------------------------------------------------ program files
function Read-IOManifest([string]$Path) {
    $map = @{}
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line.Length -gt 66 -and $line.Substring(64, 2) -eq '  ') { $map[$line.Substring(66)] = $line.Substring(0, 64) }
    }
    if ($map.Count -lt 10) { throw ("the list of fingerprints {0} is damaged" -f $Path) }
    return $map
}

# The protected list of fingerprints; a damaged one is taken again from the package copy
function Get-IOManifest($Reg) {
    $path = [string]$Reg.ManifestPath
    if ((Test-Path -LiteralPath $path) -and (Get-IOHash $path) -eq $Reg.ManifestSha256) { return Read-IOManifest $path }
    Write-IOLog 'The protected list of fingerprints is missing or changed; taking it again from the package copy' 'WARN'
    Test-IOPackageCopy $Reg
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead([string]$Reg.PackageZip)
    try {
        $entry = $zip.GetEntry('MANIFEST.sha256')
        if (-not $entry) { throw 'the package copy has no list of fingerprints' }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $path, $true)
    } finally { $zip.Dispose() }
    if ((Get-IOHash $path) -ne $Reg.ManifestSha256) { throw 'the list of fingerprints in the package copy is not the installed one' }
    Add-IONote 'fingerprints_restored' 'The protected list of IO Store program fingerprints was changed or missing and was put back'
    return Read-IOManifest $path
}

function Test-IOPackageCopy($Reg) {
    $zip = [string]$Reg.PackageZip
    if (-not (Test-Path -LiteralPath $zip) -or (Get-IOHash $zip) -ne $Reg.PackageSha256) {
        Set-IOBroken 1
        throw 'the protected copy of the package is missing or damaged (Intune installs IO Store again)'
    }
}

# Problems of a program folder against the fingerprints: "missing x", "changed x", "added x"
function Test-IOProgram([string]$Dir, [hashtable]$Manifest, [switch]$Quick) {
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Dir)) { $problems.Add('missing the whole folder ' + $Dir); return $problems.ToArray() }
    $keys = @($Manifest.Keys)
    if ($Quick) { $keys = @($keys | Where-Object { $_ -match $IOQuickFiles }) }
    foreach ($rel in $keys) {
        $p = [System.IO.Path]::Combine($Dir, $rel)
        if (-not [System.IO.File]::Exists($p)) { $problems.Add('missing ' + $rel); continue }
        if ((Get-IOHash $p) -ne $Manifest[$rel]) { $problems.Add('changed ' + $rel) }
    }
    if (-not $Quick) {
        $cut = $Dir.TrimEnd('\').Length + 1
        foreach ($f in [System.IO.Directory]::EnumerateFiles($Dir, '*', [System.IO.SearchOption]::AllDirectories)) {
            $rel = $f.Substring($cut)
            if ($Manifest.ContainsKey($rel) -or $rel -match $IOIgnoreExtra) { continue }
            $problems.Add('added ' + $rel)
        }
    }
    return $problems.ToArray()
}

function Expand-IOPackage([string]$Zip, [string]$Dest) {
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Recurse -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($Zip, $Dest)
}

# Windows calls the install, the watchdog and the self-test need beyond PowerShell (compiled once, on demand):
#  - Holders: which programs hold a file open (Windows' Restart Manager, the way Windows Update finds them);
#  - EnableDebug: the administrator's right to look at and end any program (SeDebugPrivilege). Intune runs as
#    SYSTEM, which has it on; an administrator's PowerShell has it off, and then an IO Store app that the agent
#    started for the person can't be read or ended (rc.44 by hand on the build PC: IOStore.exe stayed in use);
#  - ImagePath: a program's file with the least right Windows asks for (when .NET can't read it).
function Initialize-IOWin {
    if ('IOStoreWin' -as [type]) { return $true }
    try {
        # the C# text line by line (no here-string: the step runner carries this file inside one)
        $cs = @(
            'using System;',
            'using System.Collections.Generic;',
            'using System.Runtime.InteropServices;',
            'using System.Text;',
            'public static class IOStoreWin {',
            '    [StructLayout(LayoutKind.Sequential)]',
            '    struct RM_UNIQUE_PROCESS { public int dwProcessId; public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime; }',
            '    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]',
            '    struct RM_PROCESS_INFO {',
            '        public RM_UNIQUE_PROCESS Process;',
            '        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;',
            '        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;',
            '        public int ApplicationType; public uint AppStatus; public uint TSSessionId;',
            '        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;',
            '    }',
            '    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)] static extern int RmStartSession(out uint h, int flags, string key);',
            '    [DllImport("rstrtmgr.dll")] static extern int RmEndSession(uint h);',
            '    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]',
            '    static extern int RmRegisterResources(uint h, uint nFiles, string[] files, uint nApps, RM_UNIQUE_PROCESS[] apps, uint nServices, string[] services);',
            '    [DllImport("rstrtmgr.dll")]',
            '    static extern int RmGetList(uint h, out uint needed, ref uint count, [In, Out] RM_PROCESS_INFO[] info, ref uint reasons);',
            '    public static int[] Holders(string path) {',
            '        var list = new List<int>();',
            '        uint h;',
            '        if (RmStartSession(out h, 0, Guid.NewGuid().ToString("N")) != 0) return list.ToArray();',
            '        try {',
            '            if (RmRegisterResources(h, 1, new string[] { path }, 0, null, 0, null) != 0) return list.ToArray();',
            '            uint needed = 0, count = 0, reasons = 0;',
            '            int r = RmGetList(h, out needed, ref count, null, ref reasons);',
            '            if (r == 234 && needed > 0) {',
            '                var info = new RM_PROCESS_INFO[needed];',
            '                count = needed;',
            '                if (RmGetList(h, out needed, ref count, info, ref reasons) == 0)',
            '                    for (int i = 0; i < count; i++) list.Add(info[i].Process.dwProcessId);',
            '            }',
            '        } finally { RmEndSession(h); }',
            '        return list.ToArray();',
            '    }',
            '',
            '    [StructLayout(LayoutKind.Sequential, Pack = 1)]',
            '    struct TOKEN_PRIVILEGES { public int Count; public long Luid; public int Attributes; }',
            '    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);',
            '    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string host, string name, out long luid);',
            '    [DllImport("advapi32.dll", SetLastError = true)]',
            '    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, int len, IntPtr prev, IntPtr retLen);',
            '    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();',
            '    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);',
            '    public static bool EnableDebug() {',
            '        IntPtr token;',
            '        if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out token)) return false;',
            '        try {',
            '            var tp = new TOKEN_PRIVILEGES { Count = 1, Attributes = 2 };',
            '            if (!LookupPrivilegeValue(null, "SeDebugPrivilege", out tp.Luid)) return false;',
            '            if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;',
            '            return Marshal.GetLastWin32Error() == 0;',
            '        } finally { CloseHandle(token); }',
            '    }',
            '',
            '    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int pid);',
            '    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]',
            '    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);',
            '    public static string ImagePath(int pid) {',
            '        IntPtr h = OpenProcess(0x1000, false, pid);',
            '        if (h == IntPtr.Zero) return null;',
            '        try {',
            '            var sb = new StringBuilder(1024);',
            '            int size = sb.Capacity;',
            '            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;',
            '        } finally { CloseHandle(h); }',
            '    }',
            '}'
        ) -join "`n"
        Add-Type -TypeDefinition $cs
        $null = [IOStoreWin]::EnableDebug()
        return $true
    } catch { return $false }
}

# Which programs hold a file open: their process ids, or none when it can't be told (only for the log)
function Get-IOFileHolders([string]$Path) {
    if (-not (Initialize-IOWin)) { return @() }
    try { return @([IOStoreWin]::Holders($Path)) } catch { return @() }
}

function Get-IOHolderText([string]$Path) {
    $ids = @(Get-IOFileHolders $Path)
    if ($ids.Count -eq 0) { return '' }
    $names = foreach ($id in $ids) {
        $p = Get-Process -Id $id -ErrorAction SilentlyContinue
        if ($p) { '{0} (process {1})' -f $p.ProcessName, $id } else { 'process {0}' -f $id }
    }
    return '; held by ' + ($names -join ', ')
}

# The programs (any name) that run from the program folder, found without WMI. With the administrator's right to
# look at any program on (Initialize-IOWin); for the program folder under Program Files, a program whose file
# still can't be read is IO Store's own when it has IO Store's own name (IOStoreAgent.exe, IOStore.exe).
function Get-IORunning([string]$Dir) {
    $win = Initialize-IOWin
    $prefix = $Dir.TrimEnd('\') + '\'
    $names = $prefix.StartsWith(($env:ProgramFiles.TrimEnd('\') + '\'), [System.StringComparison]::OrdinalIgnoreCase)
    return @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $path = $null
        try { $path = $_.Path } catch { }
        if (-not $path -and $win) { try { $path = [IOStoreWin]::ImagePath($_.Id) } catch { } }
        if ($path) { $path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) }
        else { $names -and ($_.ProcessName -in @('IOStoreAgent', 'IOStore')) } })
}

# End every program that runs from the program folder (tried 10 times, a second apart). True when none is left.
function Stop-IORunning([string]$Dir) {
    for ($i = 0; $i -lt 10; $i++) {
        $left = @(Get-IORunning $Dir)
        if ($left.Count -eq 0) { return $true }
        foreach ($p in $left) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { $null = Invoke-IONative 'taskkill.exe' @('/F', '/T', '/PID', [string]$p.Id) }
        }
        Start-Sleep -Seconds 1
    }
    return (@(Get-IORunning $Dir).Count -eq 0)
}

# Older files moved aside while in use (.ioold): removed when nothing holds them any more. Returns how many are left.
function Remove-IOOld([string]$Dir) {
    $left = 0
    if (-not [System.IO.Directory]::Exists($Dir)) { return 0 }
    foreach ($f in [System.IO.Directory]::EnumerateFiles($Dir, '*.ioold', [System.IO.SearchOption]::AllDirectories)) {
        try { [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal); [System.IO.File]::Delete($f) } catch { $left++ }
    }
    return $left
}

# Put one file of the package in place. A file in use is moved aside first (Windows lets a running program's own
# file be renamed) and the new one put in its place; the old one goes when nothing holds it. '' or the reason.
function Set-IOFile([string]$Src, [string]$Dst, [switch]$Aside) {
    $dir = [System.IO.Path]::GetDirectoryName($Dst)
    if (-not [System.IO.Directory]::Exists($dir)) { [System.IO.Directory]::CreateDirectory($dir) | Out-Null }
    try {
        if ([System.IO.File]::Exists($Dst)) { [System.IO.File]::SetAttributes($Dst, [System.IO.FileAttributes]::Normal) }
        [System.IO.File]::Copy($Src, $Dst, $true)
        return ''
    } catch { $why = $_.Exception.Message }
    if (-not $Aside -or -not [System.IO.File]::Exists($Dst)) { return $why }
    $old = '{0}.{1}.ioold' -f $Dst, ([guid]::NewGuid().ToString('N').Substring(0, 8))
    try { [System.IO.File]::Move($Dst, $old) } catch { return ($why + (Get-IOHolderText $Dst)) }
    try { [System.IO.File]::Copy($Src, $Dst, $true); $script:IOAside++; return '' } catch {
        $why2 = $_.Exception.Message
        try { [System.IO.File]::Move($old, $Dst) } catch { }
        return $why2
    }
}

# Copy a checked, unpacked package over the program folder (the service must be stopped). robocopy copies the
# folder and removes what the package no longer has; then every file is compared with the package's fingerprints
# and each one that still differs is copied by itself. robocopy decides by size and time, and every file of the
# package has the same time (2020-01-01): an update from 5.0.0-rc.36 left 910 files of the same size as they were
# (rc.38 and rc.40 were put back by the install's own check). A file in use (rc.44 on the build PC: IOStore.exe)
# no longer stops it: the folder's programs are ended again, then such a file is moved aside and replaced, and a
# file robocopy could not remove is removed or moved aside too. Returns how many files were copied by themselves.
function Copy-IOProgram([string]$From, [string]$To) {
    if (-not (Test-Path -LiteralPath $To)) { New-Item -ItemType Directory -Path $To -Force | Out-Null }
    $null = Remove-IOOld $To
    $list = Join-Path $From 'MANIFEST.sha256'
    $r = Invoke-IONative 'robocopy.exe' @($From, $To, '/MIR', '/IS', '/IT', '/R:2', '/W:1', '/NP', '/NFL', '/NDL', '/NJH', '/NJS', '/XJ', '/XF', '*.ioold')
    if ($r.Code -ge 8) {
        if (-not (Test-Path -LiteralPath $list)) { throw ("copying the program failed (robocopy {0}): {1}" -f $r.Code, $r.Text) }
        Write-IOLog ("robocopy could not copy everything (code {0}); each file is checked and copied by itself" -f $r.Code) 'INFO'
    }
    $fixed = 0; $shown = 0; $script:IOAside = 0
    if (Test-Path -LiteralPath $list) {
        $want = Read-IOManifest $list
        for ($round = 1; $round -le 3; $round++) {
            $left = @($want.Keys | Where-Object {
                $p = [System.IO.Path]::Combine($To, $_)
                -not [System.IO.File]::Exists($p) -or (Get-IOHash $p) -ne $want[$_] })
            if ($left.Count -eq 0) { break }
            if ($round -gt 1) {
                $again = @(Get-IORunning $To)
                if ($again.Count) {
                    Write-IOLog ("Programs of IO Store started again during the update, ended: {0}" -f (($again | ForEach-Object { $_.ProcessName + ' (' + $_.Id + ')' }) -join ', ')) 'INFO'
                    $null = Stop-IORunning $To
                }
            }
            foreach ($rel in $left) {
                $dst = [System.IO.Path]::Combine($To, $rel)
                $why = Set-IOFile ([System.IO.Path]::Combine($From, $rel)) $dst -Aside:($round -gt 1)
                if ($why -eq '') {
                    $fixed++
                } elseif ($round -eq 3 -and $shown -lt 5) {
                    Write-IOLog ("{0} could not be copied: {1}{2}" -f $rel, $why, (Get-IOHolderText $dst)) 'WARN'; $shown++
                }
            }
            if ($round -lt 3) { Start-Sleep -Seconds 2 }
        }
        # files the package no longer has that robocopy could not remove (in use): removed, or moved aside
        $cut = $To.TrimEnd('\').Length + 1
        foreach ($f in @([System.IO.Directory]::EnumerateFiles($To, '*', [System.IO.SearchOption]::AllDirectories))) {
            $rel = $f.Substring($cut)
            if ($want.ContainsKey($rel) -or $rel -match $IOIgnoreExtra) { continue }
            try { [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal); [System.IO.File]::Delete($f) } catch {
                try { [System.IO.File]::Move($f, ('{0}.{1}.ioold' -f $f, ([guid]::NewGuid().ToString('N').Substring(0, 8)))); $script:IOAside++ } catch { }
            }
        }
        if ($fixed) { Write-IOLog ("robocopy (code {0}) left {1} file(s) as they were; copied by themselves" -f $r.Code, $fixed) 'INFO' }
        $still = Remove-IOOld $To
        if ($script:IOAside -or $still) {
            Write-IOLog ("{0} file(s) were in use and moved aside; {1} of them still held (removed at the next update or repair)" -f $script:IOAside, $still) 'INFO'
        }
    }
    # the program folder takes the access of C:\Program Files (people may read and run, not change)
    $null = Invoke-IONative 'icacls.exe' @($To, '/reset', '/T', '/C', '/Q')
    return $fixed
}

# ------------------------------------------------------------------------------------------------ the service
# The service as Windows' service manager and the registry see it. Never WMI: WMI can be slow or broken on a
# laptop (a frozen program can hold it up for minutes), and the watchdog must work exactly then.
function Get-IOService {
    $svc = Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue
    if (-not $svc) { return $null }
    $k = Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $IOS.Service) -ErrorAction SilentlyContinue
    $mode = switch ([int]$k.Start) { 2 { 'Auto' } 3 { 'Manual' } 4 { 'Disabled' } default { 'Other' } }
    $procId = 0
    $q = Invoke-IONative 'sc.exe' @('queryex', $IOS.Service)
    if ($q.Text -match 'PID\s*:\s*(\d+)') { $procId = [int]$Matches[1] }
    $age = $null
    if ($procId) {
        try { $age = [int]((Get-Date) - (Get-Process -Id $procId -ErrorAction Stop).StartTime).TotalSeconds } catch { }
    }
    return [pscustomobject]@{ State = [string]$svc.Status; ProcessId = $procId; AgeSeconds = $age
                              PathName = [string]$k.ImagePath; StartMode = $mode; StartName = [string]$k.ObjectName }
}

# The service's program: IOStoreAgent.exe, IO Store's own copy of Python (Task Manager shows "IO Store Agent",
# rc.39); python.exe in a package from before rc.39
function Get-IOServiceCommand([string]$InstallDir) {
    $exe = Join-Path $InstallDir 'python\IOStoreAgent.exe'
    if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $InstallDir 'python\python.exe' }
    return ('"{0}" -B -m iostore_agent service' -f $exe)
}

# The IO Store app's program: IOStore.exe (Task Manager shows "IO Store", rc.39); pythonw.exe before rc.39
function Get-IOAppExe([string]$InstallDir) {
    $exe = Join-Path $InstallDir 'python\IOStore.exe'
    if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $InstallDir 'python\pythonw.exe' }
    return $exe
}

function Test-IOFailureActions {
    try { $p = Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $IOS.Service) -ErrorAction Stop } catch { return $false }
    $b = [byte[]]$p.FailureActions
    if (-not $b -or $b.Length -lt 44) { return $false }
    if ([System.BitConverter]::ToUInt32($b, 0) -ne 86400) { return $false }
    $want = @(1, 5000, 1, 30000, 1, 60000)
    for ($i = 0; $i -lt 6; $i++) {
        if ([System.BitConverter]::ToUInt32($b, $b.Length - 24 + 4 * $i) -ne $want[$i]) { return $false }
    }
    return ($p.FailureActionsOnNonCrashFailures -eq 1)
}

function Stop-IOService([int]$Seconds = 45) {
    $s = Get-IOService
    if (-not $s -or $s.State -eq 'Stopped') { return }
    $null = Invoke-IONative 'sc.exe' @('stop', $IOS.Service)
    $svc = Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue
    try { if ($svc) { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($Seconds)) } }
    catch {
        if ($s.ProcessId) {
            $null = Invoke-IONative 'taskkill.exe' @('/F', '/PID', [string]$s.ProcessId)
            Write-IOLog ("The service did not stop within {0} seconds; its process {1} was ended" -f $Seconds, $s.ProcessId) 'WARN'
            Start-Sleep -Seconds 2
        }
    }
}

function Start-IOService([int]$Seconds = 60) {
    $null = Invoke-IONative 'sc.exe' @('config', $IOS.Service, 'start=', 'auto')
    $svc = Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    if ($svc.Status -eq 'Running') { return $true }
    try { Start-Service -Name $IOS.Service -ErrorAction Stop -WarningAction SilentlyContinue }
    catch { Write-IOLog ("Starting the service: {0}" -f $_.Exception.Message) 'WARN' }
    try { $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($Seconds)); return $true } catch { return $false }
}

# Stop the service (and keep Windows from starting it again meanwhile) and end every IO Store process
function Stop-IOProgram([string]$InstallDir) {
    if (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue) {
        $null = Invoke-IONative 'sc.exe' @('config', $IOS.Service, 'start=', 'disabled')
        Stop-IOService 45
    }
    # every program that runs from the program folder (IOStoreAgent.exe, IOStore.exe, python.exe, ... any name)
    if (-not (Stop-IORunning $InstallDir)) { throw 'IO Store programs are still running and could not be ended' }
}

# The program of a service changed in place ("sc.exe config <name> binPath= ..."), read back from the registry.
# The program path has quotes in it, so sc.exe gets its command line exactly as written here (Windows
# PowerShell 5.1 would pass those quotes on wrongly). No WMI (see above). False when Windows did not take it
# exactly (the service is then set up again).
function Set-IOServicePath([string]$Name, [string]$Bin) {
    $code = -1
    try {
        $si = New-Object System.Diagnostics.ProcessStartInfo
        $si.FileName = Join-Path $env:SystemRoot 'System32\sc.exe'
        $si.Arguments = ('config {0} binPath= "{1}"' -f $Name, ($Bin -replace '"', '\"'))
        $si.UseShellExecute = $false
        $si.CreateNoWindow = $true
        $si.RedirectStandardOutput = $true
        $si.RedirectStandardError = $true
        $pr = [System.Diagnostics.Process]::Start($si)
        $text = $pr.StandardOutput.ReadToEnd() + $pr.StandardError.ReadToEnd()
        if (-not $pr.WaitForExit(30000)) { try { $pr.Kill() } catch { }; throw 'sc.exe did not finish within 30 seconds' }
        $code = $pr.ExitCode
        if ($code -ne 0) { Write-IOLog ("Windows did not change the service program (sc.exe {0}): {1}" -f $code, (($text -replace '\s+', ' ').Trim())) 'WARN' }
    } catch { Write-IOLog ("The service program could not be changed: {0}" -f $_.Exception.Message) 'WARN' }
    if ($code -ne 0) { return $false }
    $k = Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name) -ErrorAction SilentlyContinue
    return ($k -and [string]$k.ImagePath -eq $Bin)
}

# Create the service, or put it right. Returns what was done: created, program, recreated, start_type, restart_on_failure
function Set-IOService([string]$InstallDir) {
    $bin = Get-IOServiceCommand $InstallDir
    $done = New-Object System.Collections.Generic.List[string]
    $s = Get-IOService
    if ($s -and ($s.PathName -ne $bin -or $s.StartName -ne 'LocalSystem')) {
        $older = ('"{0}" -B -m iostore_agent service' -f (Join-Path $InstallDir 'python\python.exe'))
        if ($s.PathName -eq $older -and $s.StartName -eq 'LocalSystem') {
            # an update from before rc.39: the same service, its program changed in place (nothing is deleted)
            Stop-IOService 45
            if (Set-IOServicePath $IOS.Service $bin) {
                Write-IOLog 'The service starts IO Store Agent (IOStoreAgent.exe) from now on, not python.exe' 'OK'
                $done.Add('program')
                $s = Get-IOService
            } else {
                Write-IOLog 'The service program could not be changed in place; setting the service up again' 'WARN'
            }
        } else {
            Write-IOLog ("The service was changed ({0}; {1}); setting it up again" -f $s.PathName, $s.StartName) 'WARN'
        }
    }
    if ($s -and ($s.PathName -ne $bin -or $s.StartName -ne 'LocalSystem')) {
        Stop-IOService 45
        $r = Invoke-IONative 'sc.exe' @('delete', $IOS.Service)
        for ($i = 0; $i -lt 20 -and (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
        if (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue) { throw ("the changed service could not be removed: {0}" -f $r.Text) }
        $s = $null
        $done.Add('recreated')
    }
    if (-not $s) {
        New-Service -Name $IOS.Service -BinaryPathName $bin -DisplayName $IOS.Display -Description $IOS.Description -StartupType Automatic | Out-Null
        if ($done.Count -eq 0) { $done.Add('created') }
        $null = Invoke-IONative 'sc.exe' @('sdset', $IOS.Service, $IOS.ServiceSddl)
    } elseif ($s.StartMode -ne 'Auto') {
        $null = Invoke-IONative 'sc.exe' @('config', $IOS.Service, 'start=', 'auto')
        $done.Add('start_type')
    }
    if (-not (Test-IOFailureActions)) {
        $r = Invoke-IONative 'sc.exe' @('failure', $IOS.Service, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
        if ($r.Code -ne 0) { throw ("the restart-on-failure setting could not be made: {0}" -f $r.Text) }
        $null = Invoke-IONative 'sc.exe' @('failureflag', $IOS.Service, '1')
        $done.Add('restart_on_failure')
    }
    return $done.ToArray()
}

# ------------------------------------------------------------------------------------------------ the agent
function Get-IOHealth([string]$DataDir) {
    try { $h = [System.IO.File]::ReadAllText((Join-Path $DataDir 'health.json')) | ConvertFrom-Json } catch { return $null }
    $t = ConvertTo-IOTime $h.written_utc
    if ($t -eq [datetime]::MinValue) { return $null }
    $h | Add-Member -NotePropertyName AgeSeconds -NotePropertyValue ([int]((Get-Date).ToUniversalTime() - $t).TotalSeconds) -Force
    return $h
}

# Wait until the running service process writes health.json (it does at once when it starts)
function Wait-IOHealth([string]$DataDir, [int]$Seconds = 90) {
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        $s = Get-IOService
        $h = Get-IOHealth $DataDir
        if ($s -and $s.State -eq 'Running' -and $h -and $h.AgeSeconds -le 90 -and [int]$h.pid -eq $s.ProcessId) { return $h }
        Start-Sleep -Seconds 3
    }
    return $null
}

# A repair for the agent to report (watchdog.json in its folder; it reads and removes the file)
# Is the laptop in standby now, or did it wake up a short time ago? Read from Windows' own power events in the System
# log (Kernel-Power 42 sleep, 107 resumed, 506 and 507 Modern Standby in and out; Power-Troubleshooter 1 back from
# sleep), never with WMI. A laptop in standby lets the agent sleep too, so its health.json gets old; restarting it
# then only made a "repair" for IT (seen at night on the build PC, rc.38), and three in a day were a red alert.
function Get-IOPowerState([int]$RecentMinutes = 15) {
    $since = (Get-Date).AddHours(-48)
    $events = @()
    foreach ($f in @(@{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 42, 107, 506, 507; StartTime = $since },
                     @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Power-Troubleshooter'; Id = 1; StartTime = $since })) {
        try { $events += @(Get-WinEvent -FilterHashtable $f -MaxEvents 1 -ErrorAction Stop) } catch { }
    }
    if ($events.Count -eq 0) { return @{ State = 'awake'; Text = '' } }
    $last = $events | Sort-Object TimeCreated -Descending | Select-Object -First 1
    $minutes = [int][Math]::Floor(((Get-Date) - $last.TimeCreated).TotalMinutes)
    if ($last.Id -eq 42 -or $last.Id -eq 506) {
        return @{ State = 'standby'; Text = ('the laptop is in standby (since {0} minutes)' -f $minutes) }
    }
    if ($minutes -lt $RecentMinutes) {
        return @{ State = 'woke'; Text = ('the laptop woke up {0} minutes ago' -f $minutes) }
    }
    return @{ State = 'awake'; Text = '' }
}

function Add-IONote([string]$What, [string]$Text, [bool]$Ok = $true) {
    Write-IOLog ("{0}: {1}" -f $What, $Text) $(if ($Ok) { 'OK' } else { 'FAIL' })
    try {
        if (-not (Test-Path -LiteralPath $IOS.DataDir)) { return }
        $path = Join-Path $IOS.DataDir 'watchdog.json'
        $list = @()
        if (Test-Path -LiteralPath $path) {
            try { $old = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json; if ($old.repairs) { $list = @($old.repairs) } } catch { }
        }
        $list = @($list) + @([ordered]@{ what = $What; text = $Text; ok = $Ok; utc = (Get-IOUtcNow) })
        if ($list.Count -gt 20) { $list = $list[($list.Count - 20)..($list.Count - 1)] }
        Write-IOJson $path ([ordered]@{ repairs = $list })
    } catch {
        Write-IOLog ("Could not leave the note for the agent: {0}" -f $_.Exception.Message) 'WARN'
    }
}

# ------------------------------------------------------------------------------------------------ the app
function Test-IOApp($Reg) {
    $want = '"{0}" "{1}" --tray' -f (Get-IOAppExe ([string]$Reg.InstallDir)), (Join-Path $Reg.InstallDir 'app\IOStore.pyw')
    $run = $null
    try { $run = (Get-ItemProperty -Path $IOS.RunKey -Name 'IOStore' -ErrorAction Stop).IOStore } catch { }
    return ($run -eq $want) -and (Test-Path -LiteralPath $IOS.StartLink)
}

function Set-IOApp([string]$InstallDir) {
    $py = Join-Path $InstallDir 'python\python.exe'
    $r = Invoke-IONative $py @('-B', '-m', 'iostore_app.install', 'add', '--pythonw', (Get-IOAppExe $InstallDir))
    if ($r.Code -ne 0) { throw ("the IO Store app could not be put in the Start menu and at sign-in: {0}" -f $r.Text) }
}

# ------------------------------------------------------------------------------------------------ the task
function Set-IOTask([string]$WatchdogPath) {
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # signed by the IO Store's code-signing certificate and trusted on this laptop (Intune profile): run it only as
    # long as the signature holds (AllSigned); otherwise as before
    $policy = 'Bypass'
    try { if ((Get-AuthenticodeSignature -LiteralPath $WatchdogPath).Status -eq 'Valid') { $policy = 'AllSigned' } } catch { }
    $arg = '-NoProfile -NonInteractive -ExecutionPolicy {1} -WindowStyle Hidden -File "{0}"' -f $WatchdogPath, $policy
    $action = New-ScheduledTaskAction -Execute $ps -Argument $arg
    $atStart = New-ScheduledTaskTrigger -AtStartup
    $atStart.Delay = 'PT2M'
    $every = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    $made = $false
    foreach ($user in @('S-1-5-18', 'SYSTEM')) {
        try {
            $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType ServiceAccount -RunLevel Highest
            Register-ScheduledTask -TaskPath $IOS.TaskPath -TaskName $IOS.TaskName -Action $action -Trigger @($atStart, $every) `
                -Settings $settings -Principal $principal -Force `
                -Description 'Checks the IO Store agent every 5 minutes and repairs it (Info Origin IT).' -ErrorAction Stop | Out-Null
            $made = $true
            break
        } catch { $lastError = $_.Exception.Message }
    }
    if (-not $made) { throw ("the watchdog task could not be made: {0}" -f $lastError) }
    $sched = New-Object -ComObject 'Schedule.Service'
    $sched.Connect()
    $folder = $sched.GetFolder($IOS.TaskPath.TrimEnd('\'))
    $folder.GetTask($IOS.TaskName).SetSecurityDescriptor($IOS.TaskSddl, 0)
}

# ------------------------------------------------------------------------------------------------ state
function Read-IOState {
    $s = @{ last_full_utc = ''; fails_in_row = 0; last_fail_text = ''; last_fail_utc = '' }
    try {
        $j = [System.IO.File]::ReadAllText((Join-Path $IOS.WatchDir 'state.json')) | ConvertFrom-Json
        foreach ($k in @($s.Keys)) { if ($null -ne $j.$k) { $s[$k] = $j.$k } }
    } catch { }
    return $s
}

function Save-IOState($State) {
    try {
        if (-not (Test-Path -LiteralPath $IOS.WatchDir)) { New-Item -ItemType Directory -Path $IOS.WatchDir -Force | Out-Null }
        Write-IOJson (Join-Path $IOS.WatchDir 'state.json') $State
    } catch { Write-IOLog ("Could not save the watchdog state: {0}" -f $_.Exception.Message) 'WARN' }
}

# ------------------------------------------------------------------------------------------------ repairs
# Put the program folder back from the protected package copy, and start the service
function Restore-IOProgram($Reg, [string]$Why) {
    Test-IOPackageCopy $Reg
    $stage = Join-Path $IOS.PackageDir 'restore'
    Expand-IOPackage ([string]$Reg.PackageZip) $stage
    try {
        $bad = @(Test-IOProgram $stage (Read-IOManifest (Join-Path $stage 'MANIFEST.sha256')))
        if ($bad.Count) { throw ("the package copy does not unpack correctly ({0})" -f $bad[0]) }
        try {
            Stop-IOProgram ([string]$Reg.InstallDir)
            $null = Copy-IOProgram $stage ([string]$Reg.InstallDir)
        } finally {
            $null = Invoke-IONative 'sc.exe' @('config', $IOS.Service, 'start=', 'auto')
        }
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    $left = @(Test-IOProgram ([string]$Reg.InstallDir) (Get-IOManifest $Reg))
    if ($left.Count) { throw ("program files could not be put back ({0})" -f $left[0]) }
    Add-IONote 'files_restored' ("IO Store program files were put back from the package: {0}" -f $Why)
    # (a missing service is set up by the next check, which then starts it)
    if ((Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue) -and -not (Start-IOService)) {
        throw 'the service does not start after the program files were put back'
    }
}

# One round of checks and repairs. Returns the number of problems it could not repair.
function Invoke-IOWatchdog([switch]$Full) {
    $reg = Get-IOReg
    if (-not $reg) { Write-IOLog 'IO Store is not installed here; nothing to check'; return 0 }
    $state = Read-IOState
    $failed = New-Object System.Collections.Generic.List[string]
    $svc = Get-IOService
    $lastFull = ConvertTo-IOTime $state.last_full_utc
    $doFull = $Full -or -not $svc -or $svc.State -ne 'Running' -or ((Get-Date).ToUniversalTime() - $lastFull).TotalHours -ge 6
    $filesDone = $false

    # 1. program files
    try {
        $manifest = Get-IOManifest $reg
        $bad = @(Test-IOProgram ([string]$reg.InstallDir) $manifest -Quick:(-not $doFull))
        if ($bad.Count) {
            $why = '{0} file(s) changed, missing or added (first: {1})' -f $bad.Count, $bad[0]
            Write-IOLog $why 'WARN'
            Restore-IOProgram $reg $why
            $filesDone = $true
        }
        if ($doFull) {
            $state.last_full_utc = Get-IOUtcNow
            Write-IOLog ("Full check: all {0} program files as installed" -f $manifest.Count)
        }
    } catch { $failed.Add(('program files: ' + $_.Exception.Message)) }

    # 2. the service is there and set up right
    try {
        foreach ($d in @(Set-IOService ([string]$reg.InstallDir))) {
            if ($d -eq 'created' -or $d -eq 'recreated') {
                Add-IONote 'service_recreated' 'The IO Store Agent service was missing or changed and was set up again'
            } else {
                Write-IOLog ("Service setting put right: {0}" -f $d) 'OK'
            }
        }
    } catch { $failed.Add(('service setup: ' + $_.Exception.Message)) }

    # 3. it runs, and 4. the agent answers
    try {
        $svc = Get-IOService
        if (-not $svc) { throw 'the service is missing' }
        if ($svc.State -ne 'Running') {
            if (Start-IOService) {
                Add-IONote 'service_started' ("The IO Store Agent service was not running ({0}) and was started" -f $svc.State.ToLowerInvariant())
            } elseif (-not $filesDone) {
                $bad = @(Test-IOProgram ([string]$reg.InstallDir) (Get-IOManifest $reg))
                $why = if ($bad.Count) { 'the service did not start; first problem: ' + $bad[0] } else { 'the service did not start' }
                Restore-IOProgram $reg $why
            } else {
                throw 'the service does not start'
            }
        } elseif ($null -ne $svc.AgeSeconds -and $svc.AgeSeconds -gt $IOS.HealthLimit) {
            $h = Get-IOHealth ([string]$reg.DataDir)
            $why = $null
            if (-not $h) { $why = 'no health.json' }
            elseif ([int]$h.pid -ne $svc.ProcessId) { $why = 'health.json is from another process' }
            elseif ($h.AgeSeconds -gt $IOS.HealthLimit) { $why = 'health.json is {0} seconds old' -f $h.AgeSeconds }
            if ($why) {
                # in standby, or just woke up: the agent writes health.json again by itself (rc.38: no restart, no
                # repair for IT); it is checked again at the next round
                $power = Get-IOPowerState 15
                if ($power.State -ne 'awake') {
                    Write-IOLog ("The agent has not written health.json ({0}), but {1}: no restart; checked again at the next round" -f $why, $power.Text)
                    $why = $null
                }
            }
            if ($why) {
                # a laptop that just woke up from sleep: the agent writes health.json again within 30 seconds
                Write-IOLog ("The agent does not answer ({0}); waiting up to 90 seconds for it" -f $why)
                if (Wait-IOHealth ([string]$reg.DataDir) 90) { $why = $null }
            }
            if ($why) {
                Write-IOLog ("The agent does not answer ({0}); restarting the service" -f $why) 'WARN'
                Stop-IOService 45
                if (-not (Start-IOService)) { throw ("the service does not start again ({0})" -f $why) }
                if (-not (Wait-IOHealth ([string]$reg.DataDir) 90)) { throw ("the agent does not answer after a restart ({0})" -f $why) }
                Add-IONote 'agent_not_answering' ("The IO Store agent did not answer ({0}); the service was restarted" -f $why)
            }
        }
    } catch { $failed.Add(('service: ' + $_.Exception.Message)) }

    # 5. the app in the Start menu and at sign-in
    try {
        if (-not (Test-IOApp $reg)) {
            Set-IOApp ([string]$reg.InstallDir)
            Add-IONote 'app_shortcuts' 'The IO Store app was missing from the Start menu or from sign-in and was put back'
        }
    } catch { $failed.Add(('app: ' + $_.Exception.Message)) }

    # result: Intune installs again after 3 rounds in a row that could not repair the laptop
    if ($failed.Count) {
        $state.fails_in_row = [int]$state.fails_in_row + 1
        $text = $failed -join '; '
        foreach ($f in $failed) { Write-IOLog $f 'FAIL' }
        $lastNote = ConvertTo-IOTime $state.last_fail_utc
        if ($text -ne $state.last_fail_text -or ((Get-Date).ToUniversalTime() - $lastNote).TotalHours -ge 6) {
            Add-IONote 'watchdog_failed' ("The IO Store watchdog could not repair this laptop: {0}" -f $text) $false
            $state.last_fail_text = $text
            $state.last_fail_utc = Get-IOUtcNow
        }
        if ($state.fails_in_row -ge $IOS.FailLimit -and [int]$reg.Broken -ne 1) {
            Set-IOBroken 1
            Write-IOLog ("{0} rounds in a row could not repair the laptop: marked Broken, so Intune installs IO Store again" -f $state.fails_in_row) 'FAIL'
        }
    } else {
        if ([int]$state.fails_in_row -gt 0) { Write-IOLog 'Everything is right again' 'OK' }
        $state.fails_in_row = 0
        $state.last_fail_text = ''
        if ([int]$reg.Broken -eq 1) { Set-IOBroken 0; Write-IOLog 'Broken mark taken away: IO Store is right again' 'OK' }
    }
    Save-IOState $state
    return $failed.Count
}

if ($LoadOnly) { return }

# ------------------------------------------------------------------------------------------------ main
$script:IOLogFile = Join-Path $IOS.WatchDir 'watchdog.log'
$script:IOEcho = [bool]$Echo
if (-not (Test-Path -LiteralPath (Join-Path $IOS.PackageDir 'busy.lock')) -and -not (Get-IOReg)) {
    Write-IOLog 'IO Store is not installed here; nothing to check'
    exit 0
}
$lock = Lock-IOPackage 0
if (-not $lock) {
    Write-IOLog 'An install or another repair is running; this round is skipped'
    exit 0
}
$rc = 1
try {
    $rc = Invoke-IOWatchdog -Full:$Full
} catch {
    Write-IOLog ("Watchdog error: {0}" -f $_.Exception.Message) 'FAIL'
} finally {
    $lock.Dispose()
}
if ($rc -ne 0) { exit 1 }
exit 0
