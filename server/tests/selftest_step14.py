"""Self-test for Step 14 (5.0.0-rc.38): winget options in quotes, the watchdog and a laptop in standby, the build PC.

    python tests/selftest_step14.py fake [--data <folder>] --agent-src <agent> [--app-src <app>] [--package-src <package>]
                                         [--scripts C:\\IOStore\\scripts]

Nothing is installed and nothing on this computer is changed:

 - IT's install options for winget are split the way Windows splits a command line: an option in double quotes is one
   option, without the quotes, and Python quotes it once when it starts winget. Before, the quotes stayed in it, so
   --override "--quiet --wait --add ..." (Microsoft C++ Build Tools) reached the installer as one quoted word.
 - The watchdog leaves the agent of a laptop in standby, or woken up less than 15 minutes ago, alone (its health.json
   is old only because the laptop slept): no restart and no repair for IT. Read from Windows' power events, never WMI.
 - The step runner keeps IO Store from Intune paused for the whole run on the build PC (Step 9.1: a round of the
   watchdog that was already running started the service again; the tests then met the real agent).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def function_source(text: str, name: str) -> str:
    """The source of one top-level Python function (up to the next top-level line)."""
    start = text.find(f"\ndef {name}(")
    if start < 0:
        return ""
    end = start + 1
    lines = text[start + 1:].split("\n")
    out = [lines[0]]
    for line in lines[1:]:
        if line and not line.startswith((" ", "\t")):
            break
        out.append(line)
    return "\n".join(out)


def load_split(text: str, name: str):
    src = function_source(text, "split_args")
    ns: dict = {}
    if src:
        exec(compile(src, name, "exec"), ns)  # noqa: S102 - our own function, read from our own file
    return ns.get("split_args")


def fake(args) -> int:
    agent_src = Path(args.agent_src) if args.agent_src else ROOT.parent / "agent"
    app_src = Path(args.app_src) if args.app_src else ROOT.parent / "app"
    pkg_src = Path(args.package_src) if args.package_src else ROOT.parent / "package"

    # 1. winget options in quotes
    wa = read(agent_src / "iostore_agent" / "winact.py")
    pj = read(app_src / "iostore_app" / "personjob.py")
    split = load_split(wa, "winact.py")
    split_app = load_split(pj, "personjob.py")
    bt = '--override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"'
    cases = {
        bt: ["--override", "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"],
        r'--location "C:\Program Files\Contoso Tool" --force': ["--location", r"C:\Program Files\Contoso Tool", "--force"],
        "  --custom   /S  ": ["--custom", "/S"],
        '--custom ""': ["--custom", ""],
        "": [],
        '--override "--a --b': ["--override", "--a --b"],
    }
    got = {k: (split(k) if split else None) for k in cases}
    check("IT's winget options are split the Windows way: an option in quotes is one option without the quotes "
          "(C++ Build Tools with --override), paths keep their backslashes, extra spaces do not count",
          got == cases, str({k: v for k, v in got.items() if v != cases[k]} or "all as expected"))
    line = subprocess.list2cmdline(["winget", "install", "--id", "Microsoft.VisualStudio.BuildTools"] + (split(bt) if split else []))
    check("winget gets the override once in quotes, as typed: the installer sees its own options",
          line.endswith('--override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools '
                        '--includeRecommended"') and '\\"' not in line, line)
    check("The agent uses it for installs for everyone (also on the build PC, as SYSTEM); shlex is gone",
          wa.count("cmd += split_args(extra_args) if extra_args else []") == 2 and "shlex" not in wa)
    if pj:   # the app's source is not on the VM
        check("The person's IO Store app splits options for installs only for them the same way",
              split_app is not None and all(split_app(k) == v for k, v in cases.items())
              and "return cmd + (split_args(args) if args else [])" in pj and "shlex" not in pj)

    # 2. the watchdog and a laptop in standby (the package's source is not on the VM)
    wd = read(pkg_src / "IOStore-Watchdog.ps1")
    if wd:
        watchdog_checks(wd)
    # 3. the build PC (only where the scripts are)
    if args.scripts:
        runner_checks(Path(args.scripts))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def watchdog_checks(wd: str) -> None:
    check("The watchdog reads Windows' power events (sleep, resume, Modern Standby in and out; never WMI)",
          all(x in wd for x in ("function Get-IOPowerState", "Microsoft-Windows-Kernel-Power", "Id = 42, 107, 506, 507",
                                "Microsoft-Windows-Power-Troubleshooter", "Get-WinEvent"))
          and not any(x in wd for x in ("Get-CimInstance", "Get-WmiObject")))
    i_power = wd.find("$power = Get-IOPowerState 15")
    i_wait = wd.find("waiting up to 90 seconds for it")
    i_restart = wd.find("restarting the service")
    check("A quiet agent on a laptop in standby or just woken up is not restarted and makes no repair for IT; it is "
          "checked again at the next round (before the 90-second wait and the restart)",
          0 < i_power < i_wait < i_restart and "if ($power.State -ne 'awake')" in wd
          and "no restart; checked again at the next round" in wd)
    check("A stopped service is still started at once (standby or not)",
          "if ($svc.State -ne 'Running') {" in wd and wd.find("if ($svc.State -ne 'Running') {") < i_power)
    check("The package scripts stay plain ASCII", all(ord(c) < 128 for c in wd))


def runner_checks(sd: Path) -> None:
    if True:
        runner = next(iter(sorted(sd.glob("Run-Step*.ps1"), reverse=True)), None)
        rt = read(runner) if runner else ""
        i_dis = rt.find("Disable-ScheduledTask -TaskPath $PkgTaskPath")
        i_rounds = rt.find("(Get-WatchdogRounds).Count -gt 0")
        i_scdis = rt.find("'config', $PkgService, 'start=', 'disabled'")
        i_stopsvc = rt.find("Stop-Service -Name $PkgService -Force -ErrorAction Stop } catch { }")
        check("The runner turns the watchdog off, lets a round that is running finish (or ends it after 4 minutes), "
              "sets the service to Disabled and only then stops it",
              0 < i_dis < i_rounds < i_scdis < i_stopsvc and "IOStore-Watchdog\\.ps1" in rt
              and "Stop-ScheduledTask -TaskPath $PkgTaskPath" in rt, runner.name if runner else "no Run-Step script")
        i_back = rt.find("'config', $PkgService, 'start=', $script:PkgStartType")
        i_start = rt.find("try { Start-Service -Name $PkgService -ErrorAction Stop }")
        check("At the end the start type is put back (as it was: auto, delayed-auto or demand) before the service starts",
              0 < i_back < i_start and "function Get-PackageStartType" in rt and "'delayed-auto'" in rt)
        check("Before the tests on this PC the runner checks the service is still stopped (and stops the run if it "
              "can't be stopped again)",
              "if (-not $stop -and $RealPkg) { Assert-RealPackagePaused }" in rt and "function Assert-RealPackagePaused" in rt
              and rt.find("Assert-RealPackagePaused }") < rt.find("The test agent reads this PC once"))
        rs = read(sd / "Resume-IOStore.ps1")
        check("Resume-IOStore.ps1 sets the start type back when a run left it Disabled, then starts the service",
              "[int]$sk.Start -eq 4" in rs and "sc.exe config $Service start= $want" in rs
              and rs.find("sc.exe config $Service start= $want") < rs.find("Start-Service -Name $Service"))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default="")
    p.add_argument("--app-src", default="")
    p.add_argument("--package-src", default="")
    p.add_argument("--scripts", default="")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
