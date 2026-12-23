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
          "Read-IOManifest $list" in copy and "Get-IOHash $p" in copy and "[System.IO.File]::Copy(" in copy)
    check("A file that still differs is tried 3 times (a read-only one too)", "FileAttributes]::Normal" in copy
          and "$round -le 3" in copy)
    check("The install log says how many files robocopy left", "copied by themselves" in copy)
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
