"""Self-test for Step 17 (5.0.0-rc.41): an update of IO Store over an older IO Store puts every file in place.

    python tests/selftest_step17.py laptop --package-src C:\\IOStore\\src\\package     (Windows, as administrator)
    python tests/selftest_step17.py files  --package-src <package folder>              (anywhere: the source only)

Why: every update from 5.0.0-rc.36 (to rc.38 and to rc.40) stopped with "the program could not be put in place:
910 problem(s)" and went back to rc.36. Every file of the package has the same time (2020-01-01, so that two
builds of the same source are the same), and Windows' copy tool (robocopy) left the files that kept their size as
they were. The update now compares every file with the package's fingerprints after the copy and copies each one
that still differs by itself; the way back to the version before uses the same copy.

The laptop part does it all in a folder of its own under %TEMP% (IO Store itself is not touched):
 - two pretend packages made like the real one (the same names, the same sizes, other contents, the same time;
   one file only in the old one, one only in the new one, one with another size);
 - the old one installed, then the new one over it: every file is the new one, nothing old is left;
 - robocopy alone, the way rc.40 copied: how many files it leaves (shown, so the cause is seen on this PC);
 - files in use (rc.46): programs that run from the folder (pretend ones: copies of ping.exe) are ended again,
   a file another program holds open is moved aside and replaced, and goes once nothing holds it; Windows'
   Restart Manager names the program that holds a file;
 - the way back: the old one over the new one;
 - the service of an older IO Store (python.exe) changed to IOStoreAgent.exe in place, in a folder with a space
   in its name, on a test service of its own (IOStoreSelfTest17, never started, removed at the end).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ZIP_TIME = (2020, 1, 1, 0, 0, 0)      # the same time the real package gives every file (build_package.py)
SAME = 300                            # files that keep their size from the old package to the new one

TEST_PS1 = r'''
param([string]$Lib, [string]$Work, [string]$Out, [string]$OldZip, [string]$NewZip)
$ErrorActionPreference = 'Stop'
. $Lib -LoadOnly
$script:IOLogFile = Join-Path $Work 'copy.log'
$res = New-Object System.Collections.Generic.List[object]
function Note([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $res.Add([ordered]@{ name = $Name; ok = $Ok; detail = $Detail })
}
function Save { [System.IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $res.ToArray() -Depth 3)) }
try {
    # IO Store's own programs that run now (the app the agent started for you): can this administrator's
    # PowerShell see their file, before and after the right to look at any program is turned on (rc.46)?
    $own = @(Get-Process -Name 'IOStore', 'IOStoreAgent' -ErrorAction SilentlyContinue)
    $before = @($own | Where-Object { $x = $null; try { $x = $_.Path } catch { }; [bool]$x }).Count
    $win = Initialize-IOWin
    $after = @($own | Where-Object { $x = $null; try { $x = $_.Path } catch { }; if (-not $x) { try { $x = [IOStoreWin]::ImagePath($_.Id) } catch { } }; [bool]$x }).Count
    $seenOwn = @(Get-IORunning (Join-Path $env:ProgramFiles 'IO Store')).Count
    Note "The install turns on the administrator's right to see and end any program, and sees IO Store's own programs that run now" ($win -and $after -eq $own.Count -and $seenOwn -ge $own.Count) ("{0} running; their file readable before: {1}, after: {2}; found as IO Store's: {3}" -f $own.Count, $before, $after, $seenOwn)

    $stOld = Join-Path $Work 'stage-old'
    $stNew = Join-Path $Work 'stage-new'
    Expand-IOPackage $OldZip $stOld
    Expand-IOPackage $NewZip $stNew
    $mOld = Read-IOManifest (Join-Path $stOld 'MANIFEST.sha256')
    $mNew = Read-IOManifest (Join-Path $stNew 'MANIFEST.sha256')
    $a = @(Test-IOProgram $stOld $mOld); $b = @(Test-IOProgram $stNew $mNew)
    $t = (Get-Item -LiteralPath (Join-Path $stNew 'python\Lib\same\__pycache__\m1.cpython-314.pyc')).LastWriteTime
    Note 'Both pretend packages unpack correctly (every file 2020-01-01, like the real package)' (($a.Count + $b.Count) -eq 0 -and $t.Year -eq 2020) ("{0} and {1} files, {2}" -f $mOld.Count, $mNew.Count, $t.ToString('yyyy-MM-dd'))

    # a fresh install (this always worked)
    $inst = Join-Path $Work 'IO Store'
    $null = Copy-IOProgram $stOld $inst
    $left = @(Test-IOProgram $inst $mOld)
    Note 'A fresh install puts every file in place' ($left.Count -eq 0) ($(if ($left.Count) { "{0} problem(s), first: {1}" -f $left.Count, $left[0] } else { "{0} files" -f $mOld.Count }))

    # robocopy alone, the way rc.40 copied an update (shown: the cause on this PC)
    $rob = Join-Path $Work 'robocopy only'
    $null = Copy-IOProgram $stOld $rob
    $r = Invoke-IONative 'robocopy.exe' @($stNew, $rob, '/MIR', '/IS', '/IT', '/R:3', '/W:2', '/NP', '/NFL', '/NDL', '/NJH', '/NJS', '/XJ')
    $robLeft = @(Test-IOProgram $rob $mNew)
    Note 'robocopy alone, the way rc.40 copied an update (shown only)' $true ("robocopy code {0}; files it left as they were: {1}" -f $r.Code, $robLeft.Count)

    # the update
    $fixed = Copy-IOProgram $stNew $inst
    $left = @(Test-IOProgram $inst $mNew)
    Note 'An update over the older version puts every file in place (the install would go on)' ($left.Count -eq 0) ($(if ($left.Count) { "{0} problem(s), first: {1}" -f $left.Count, $left[0] } else { "{0} files; {1} copied by themselves after robocopy" -f $mNew.Count, $fixed }))
    Note 'The file only in the old version is gone, the new one is there' ((-not (Test-Path -LiteralPath (Join-Path $inst 'app\gone.py'))) -and (Test-Path -LiteralPath (Join-Path $inst 'app\added.py'))) ''
    $log = ''
    if (Test-Path -LiteralPath $script:IOLogFile) { $log = [System.IO.File]::ReadAllText($script:IOLogFile) }
    Note 'The install log says what robocopy left' (($fixed -eq 0) -or ($log -match 'copied by themselves')) ((($log -split "`n") | Where-Object { $_ -match 'robocopy' } | Select-Object -First 1))

    # files in use (rc.46; rc.44 on the build PC: IOStore.exe in use, the update went back): a program of the
    # folder that runs (it is ended again), and a file another program holds open (moved aside and replaced)
    $use = Join-Path $Work 'In use\IO Store'
    $null = Copy-IOProgram $stOld $use
    $hold = @()
    try {
        $h1 = Join-Path $use 'python\Holder.exe'
        if (Test-Path -LiteralPath $h1) {
            $hold += Start-Process -FilePath $h1 -ArgumentList @('-n', '120', '127.0.0.1') -WindowStyle Hidden -PassThru
            $hold += Start-Process -FilePath (Join-Path $use 'python\Holder2.exe') -ArgumentList @('-n', '120', '127.0.0.1') -WindowStyle Hidden -PassThru
        }
        $held = Join-Path $use 'app\iostore_app\window.py'
        $cmd = "`$f = [System.IO.File]::Open('" + $held + "', 'Open', 'Read', 'Read, Delete'); Start-Sleep -Seconds 120"
        $hp = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList @('-NoProfile', '-Command', $cmd) -WindowStyle Hidden -PassThru
        $hold += $hp
        $seen = @()
        for ($i = 0; $i -lt 40 -and -not ($seen -contains $hp.Id); $i++) { Start-Sleep -Milliseconds 250; $seen = @(Get-IOFileHolders $held) }
        Note "Windows' Restart Manager tells which program holds a file (the log names it when a file can't be replaced)" ($seen -contains $hp.Id) ("holders: {0}; the test's holder: {1}" -f ($seen -join ', '), $hp.Id)
        $fx = Copy-IOProgram $stNew $use
        $left = @(Test-IOProgram $use $mNew)
        $log = ''
        if (Test-Path -LiteralPath $script:IOLogFile) { $log = [System.IO.File]::ReadAllText($script:IOLogFile) }
        $ran = @($hold | Where-Object { $_.Id -ne $hp.Id })
        Note 'An update while programs of the folder run (as IOStore.exe did on the build PC) and a file is held open: the programs are ended again, the held file is moved aside and replaced; robocopy failing on them does not stop it' ($left.Count -eq 0 -and ($ran.Count -eq 0 -or $log -match 'started again during the update') -and $log -match 'moved aside') ($(if ($left.Count) { "{0} problem(s), first: {1}" -f $left.Count, $left[0] } else { "{0} copied by themselves; {1}" -f $fx, ((($log -split "`n") | Where-Object { $_ -match 'moved aside|started again' }) -join ' | ') }))
        try { $hp.Kill() } catch { }
        $null = $hp.WaitForExit(10000)
        $gone = Remove-IOOld $use
        $olds = @([System.IO.Directory]::GetFiles($use, '*.ioold', [System.IO.SearchOption]::AllDirectories))
        Note 'The older file moved aside goes once nothing holds it (the next update or repair removes it)' ($gone -eq 0 -and $olds.Count -eq 0) ("left: {0}" -f $olds.Count)
    } finally {
        foreach ($p in $hold) { try { if (-not $p.HasExited) { $p.Kill() } } catch { } }
    }

    # the way back (what happens when an update fails later)
    $null = Copy-IOProgram $stOld $inst
    $left = @(Test-IOProgram $inst $mOld)
    Note 'The way back to the version before puts every old file in place' ($left.Count -eq 0) ($(if ($left.Count) { "{0} problem(s), first: {1}" -f $left.Count, $left[0] } else { '' }))

    # the service of an older IO Store, changed to IOStoreAgent.exe in place
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) {
        Note 'The service program changed in place (needs PowerShell as administrator)' $false 'not run'
    } else {
        $IOS.Service = 'IOStoreSelfTest17'
        $IOS.Display = 'IO Store self-test 17 (removed at once)'
        $IOS.Description = 'A test service of the Step 17 self-test; never started.'
        $dir = Join-Path $Work 'Program Files\IO Store'
        New-Item -ItemType Directory -Path (Join-Path $dir 'python') -Force | Out-Null
        foreach ($n in @('python.exe', 'IOStoreAgent.exe')) { [System.IO.File]::WriteAllBytes((Join-Path $dir ('python\' + $n)), [byte[]]@(0)) }
        $older = ('"{0}" -B -m iostore_agent service' -f (Join-Path $dir 'python\python.exe'))
        $null = Invoke-IONative 'sc.exe' @('delete', $IOS.Service)
        try {
            New-Service -Name $IOS.Service -BinaryPathName $older -DisplayName $IOS.Display -StartupType Manual | Out-Null
            $done = @(Set-IOService $dir)
            $s = Get-IOService
            $want = Get-IOServiceCommand $dir
            Note 'The service of an older IO Store starts IOStoreAgent.exe, changed in place (not removed and set up again)' (($s.PathName -eq $want) -and ($done -contains 'program') -and -not ($done -contains 'recreated')) ("{0} | {1}" -f ($done -join ', '), $s.PathName)
            $again = @(Set-IOService $dir)
            Note 'A second time nothing changes' (-not ($again -contains 'program') -and -not ($again -contains 'recreated')) ($again -join ', ')
        } finally {
            $null = Invoke-IONative 'sc.exe' @('delete', $IOS.Service)
            Start-Sleep -Seconds 1
            Note 'The test service is removed' (-not (Get-Service -Name $IOS.Service -ErrorAction SilentlyContinue)) ''
        }
    }
} catch {
    Note 'The test ran to its end' $false $_.Exception.Message
}
Save
'''


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def make_zip(path: Path, files: dict[str, bytes]) -> None:
    """A pretend package made like build_package.py makes the real one: the same time on every entry, and
    MANIFEST.sha256 (SHA-256, two spaces, the path with backslashes) inside."""
    lines = [f"{hashlib.sha256(data).hexdigest()}  {rel}" for rel, data in sorted(files.items())]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for rel, data in sorted(files.items()):
            z.writestr(zipfile.ZipInfo(rel.replace("\\", "/"), ZIP_TIME), data)
        z.writestr(zipfile.ZipInfo("MANIFEST.sha256", ZIP_TIME), ("\n".join(lines) + "\n").encode("ascii"))


def packages(work: Path) -> tuple[Path, Path]:
    old: dict[str, bytes] = {}
    new: dict[str, bytes] = {}
    for i in range(1, SAME + 1):
        rel = f"python\\Lib\\same\\__pycache__\\m{i}.cpython-314.pyc" if i <= 2 else \
              f"python\\Lib\\pkg{i % 7}\\__pycache__\\m{i}.cpython-314.pyc"
        size = 120 + (i * 37) % 900
        old[rel] = bytes([(i + k) % 251 for k in range(size)])
        new[rel] = bytes([(i * 3 + k + 1) % 251 for k in range(size)])        # the same size, another content
    old["app\\iostore_app\\window.py"] = b"# old\n" * 40
    new["app\\iostore_app\\window.py"] = b"# the new one, longer\n" * 40       # another size
    old["app\\gone.py"] = b"# only in the old version\n"
    new["app\\added.py"] = b"# only in the new version\n"
    for rel in ("python\\python.exe", "package.json"):
        old[rel] = new[rel] = f"{rel} that does not change\n".encode("ascii")
    ping = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
    if ping.is_file():                       # programs that run from the folder during the in-use test
        exe = ping.read_bytes()
        old["python\\Holder.exe"] = old["python\\Holder2.exe"] = exe
        new["python\\Holder.exe"] = exe[:-1] + bytes([exe[-1] ^ 1])      # the same size, another content
        new["python\\Holder2.exe"] = exe + b"\0" * 512                    # another size
    a, b = work / "IOStore-old.zip", work / "IOStore-new.zip"
    make_zip(a, old)
    make_zip(b, new)
    return a, b


def laptop_part(args) -> None:
    lib = Path(args.package_src) / "IOStore-Watchdog.ps1"
    if not check("The watchdog script is there", lib.is_file(), str(lib)):
        return
    work = Path(tempfile.mkdtemp(prefix="iostore-step17-"))
    try:
        old_zip, new_zip = packages(work)
        script = work / "test17.ps1"
        script.write_text(TEST_PS1, encoding="ascii")
        out = work / "result.json"
        ps = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        try:
            r = subprocess.run([str(ps), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                                "-Lib", str(lib), "-Work", str(work), "-Out", str(out),
                                "-OldZip", str(old_zip), "-NewZip", str(new_zip)],
                               capture_output=True, text=True, timeout=600)
            text = (r.stdout + r.stderr).strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            check("Windows PowerShell runs the test", False, str(e))
            return
        try:
            rows = json.loads(out.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            check("Windows PowerShell runs the test", False, text[-400:])
            return
        if isinstance(rows, dict):
            rows = [rows]
        for row in rows:
            check(str(row.get("name")), bool(row.get("ok")), str(row.get("detail") or ""))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def files_part(args) -> None:
    pkg = Path(args.package_src)
    wd = read(pkg / "IOStore-Watchdog.ps1")
    ins = read(pkg / "install.ps1")
    i = wd.find("function Copy-IOProgram(")
    copy = wd[i:wd.find("\n}\n", i)] if i >= 0 else ""
    check("The copy compares every file with the package's fingerprints after robocopy",
          "Read-IOManifest $list" in copy and "Get-IOHash $p" in copy and "Set-IOFile (" in copy
          and "[System.IO.File]::Copy($Src, $Dst, $true)" in wd)
    check("A file that still differs is tried 3 times (a read-only one too)", "FileAttributes]::Normal" in copy
          and "$round -le 3" in copy)
    check("The install log says how many files robocopy left", "copied by themselves" in copy)
    k = wd.find("function Set-IOFile(")
    sf = wd[k:wd.find("\n}\n", k)] if k >= 0 else ""
    check("A file in use is moved aside and replaced (rc.46); robocopy failing does not stop the copy; the folder's "
          "programs of any name are ended again; older files moved aside are left out of the check and removed later",
          "[System.IO.File]::Move($Dst, $old)" in sf and "'/XF', '*.ioold'" in copy and "Stop-IORunning $To" in copy
          and "Remove-IOOld $To" in copy and "|\\.ioold$)'" in wd and "function Get-IOFileHolders(" in wd
          and "RmGetList" in wd and "Stop-IORunning $InstallDir" in wd)
    check("The install and the way back use the same copy",
          "$null = Copy-IOProgram $stage $installDir" in ins and "$null = Copy-IOProgram $stage ([string]$Reg.InstallDir)" in wd)
    j = wd.find("function Set-IOServicePath(")
    sp = wd[j:wd.find("\n}\n", j)] if j >= 0 else ""
    check("The service program is changed in place with sc.exe and an exact command line (no WMI)",
          "ProcessStartInfo" in sp and "binPath=" in sp and "Cim" not in sp and "Wmi" not in sp
          and "ImagePath -eq $Bin" in sp)
    k = wd.find("function Set-IOService(")
    ss = wd[k:wd.find("\n}\n", k)] if k >= 0 else ""
    check("An older IO Store's service is changed in place before it would be removed",
          0 <= ss.find("Set-IOServicePath $IOS.Service $bin") < ss.find("'delete', $IOS.Service"))
    check("The scripts are plain ASCII", all(ord(c) < 128 for c in wd + ins))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["laptop", "files"])
    p.add_argument("--package-src", default=str(ROOT.parent / "package"))
    args = p.parse_args()
    files_part(args)
    if args.part == "laptop":
        if os.name != "nt":
            check("The laptop part runs on Windows", False, "run it on the build PC")
        else:
            laptop_part(args)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
