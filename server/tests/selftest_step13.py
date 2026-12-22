"""Self-test for Step 13 (5.0.0-rc.37): the firewall read the way Windows Security shows it; IO Store on the build PC.

    python tests/selftest_step13.py fake [--data <folder>] --agent-src <agent folder> [--scripts C:\\IOStore\\scripts]

Pretend readings only (nothing is read from this computer's firewall, nothing is changed):

 - Before rc.37 the agent read only the laptop's own Windows Firewall setting of each network type. A laptop whose
   firewall Intune keeps on, with its own setting still off from before, showed "Firewall off" in the panel while
   Windows Security showed it on (IOTPL151PC147). Now Windows Security's own answer comes first; without one, Windows
   Firewall as it is in force (a group policy, then Intune, then the laptop's own setting); another company's
   firewall program counts when Windows Security knows it; nothing read at all is "not known" (no alarm).
 - The server takes only "on" from it, as before; the IO Store app names another company's firewall.
 - The build PC runs IO Store from Intune like every laptop: the step runner pauses the service and its watchdog
   while the self-tests run and starts both again at the end (also when the run stops early); Resume-IOStore.ps1
   does it by hand. Checked in the scripts when --scripts is given (on the PC where IO Store is built).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import agentapi  # noqa: E402
from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def ascii_only(path: Path) -> bool:
    try:
        return all(ord(ch) < 128 for ch in path.read_text(encoding="utf-8"))
    except OSError:
        return False


def fake(args) -> int:
    agent_src = Path(args.agent_src) if args.agent_src else ROOT.parent / "agent"
    sys.path.insert(0, str(agent_src))
    from iostore_agent import firewallcheck as fw

    ON = {"domain": True, "private": True, "public": True}
    OFF = {"domain": False, "private": False, "public": False}
    NONE = {"domain": None, "private": None, "public": None}

    # 1. the laptop's own setting is off, Intune keeps it on (IOTPL151PC147): on, without Windows Security's answer too
    r1 = fw.judge(OFF, ON, NONE, None, [])
    r1b = fw.judge(OFF, NONE, NONE, fw.WSC_GOOD, [])
    check("The laptop's own setting off while Intune keeps the firewall on: on (it was 'Firewall off' before rc.37), "
          "also when only Windows Security answers", r1["on"] is True and r1["by"] == "Windows Firewall"
          and r1["local"] == OFF and r1b["on"] is True and r1b["source"] == "Windows Security", f"{r1} | {r1b}")

    # 2. what is in force: a group policy first, then Intune, then the laptop's own
    order = fw.in_force({"domain": True, "private": True, "public": True},
                        {"domain": True, "private": False, "public": None},
                        {"domain": False, "private": None, "public": None})
    check("In force for each network type: a group policy's setting first, then Intune's, then the laptop's own",
          order == {"domain": False, "private": False, "public": True}, str(order))
    r2 = fw.judge(ON, NONE, {"domain": False, "private": None, "public": None}, None, [])
    check("A group policy that turns one network type off: off (without Windows Security's answer)", r2["on"] is False, str(r2))

    # 3. Windows Security's own answer comes first
    cases = {
        "good, the laptop's own off": fw.judge(OFF, NONE, NONE, fw.WSC_GOOD, [])["on"],
        "poor, all on": fw.judge(ON, ON, NONE, fw.WSC_POOR, [])["on"],
        "snoozed, all on": fw.judge(ON, NONE, NONE, fw.WSC_SNOOZE, [])["on"],
        "not watched, all on": fw.judge(ON, NONE, NONE, fw.WSC_NOT_MONITORED, [])["on"],
        "not watched, private off": fw.judge({"domain": True, "private": False, "public": True}, NONE, NONE,
                                             fw.WSC_NOT_MONITORED, [])["on"],
        "an unknown answer, all on": fw.judge(ON, NONE, NONE, 7, [])["on"],
    }
    check("Windows Security's answer decides when it gives one (good on; poor or snoozed off); when it does not watch "
          "the firewall (or answers something unknown), Windows Firewall as in force decides",
          cases == {"good, the laptop's own off": True, "poor, all on": False, "snoozed, all on": False,
                    "not watched, all on": True, "not watched, private off": False,
                    "an unknown answer, all on": True}, str(cases))

    # 4. another company's firewall program
    sophos = [{"name": "Sophos Firewall", "on": True}, {"name": "Old Firewall", "on": False}]
    r4 = fw.judge(OFF, NONE, NONE, None, sophos)
    r4b = fw.judge(OFF, NONE, NONE, fw.WSC_GOOD, sophos)
    check("Another company's firewall program that is on counts (named, the ones that are off are left out)",
          r4["on"] is True and r4["by"] == "Sophos Firewall" and r4["others"] == ["Sophos Firewall"]
          and r4b["on"] is True and r4b["by"] == "Sophos Firewall", f"{r4} | {r4b}")
    states = [fw.product_on(0x061100), fw.product_on(0x041000), fw.product_on(0x060100), fw.product_on(0x040000),
              fw.product_on("x"), fw.product_on(None)]
    check("Windows Security's state of a firewall program is read right (0x061100 and 0x041000 on, 0x060100 and "
          "0x040000 off, nonsense off)", states == [True, True, False, False, False, False], str(states))

    # 5. nothing read: not known, no alarm; the server keeps "not known" as not reported
    r5 = fw.judge(NONE, None, None, None, None)
    flags = [agentapi._health_flags({"firewall": r})["Firewall"] for r in (r5, r1, r2, r4)]
    check("Nothing could be read: not known (no alarm); the server takes only on (not known, on, off, on)",
          r5["on"] is None and flags == [None, True, False, True], f"{r5} {flags}")
    check("What the agent reports keeps the network types as before (collect and older panels read them)",
          set(r1["profiles"]) == {"domain", "private", "public"} and all(isinstance(v, bool) for v in r1["profiles"].values()),
          str(r1["profiles"]))
    texts = [fw.describe(r1b), fw.describe(r2), fw.describe(r4), fw.describe(r5)]
    check("The agent's collect line says how it was judged",
          texts[0].startswith("on (Windows Security") and texts[1].startswith("OFF (Windows Firewall as in force")
          and "other firewall: Sophos Firewall" in texts[2] and texts[3] == "not known", " | ".join(texts))

    # 6. the agent reads all of it from Windows
    ws = (agent_src / "iostore_agent" / "winsys.py").read_text(encoding="utf-8")
    check("The agent asks Windows Security (WscGetSecurityProviderHealth, firewall), reads Intune's and a group "
          "policy's settings, and the firewall programs Windows Security knows; no answer (S_FALSE) is not 'off'",
          all(x in ws for x in ("WscGetSecurityProviderHealth", "WSC_SECURITY_PROVIDER_FIREWALL = 0x1",
                                r'FIREWALL_POLICY + r"\Mdm"', r"SOFTWARE\Policies\Microsoft\WindowsFirewall",
                                "SecurityCenter2", "FirewallProduct", "firewallcheck.judge", "if hr != 0:"))
          and '"on": all(profiles.values())' not in ws)
    api = (agent_src / "iostore_agent" / "appapi.py").read_text(encoding="utf-8")
    check("The IO Store app's My laptop names another company's firewall when that one protects the laptop",
          '"On (" + ", ".join(others) + ")"' in api and '"Firewall" if by_other else "Windows Firewall"' in api)
    check("The changed agent files are plain ASCII",
          all(ascii_only(agent_src / "iostore_agent" / f) for f in ("firewallcheck.py", "winsys.py", "appapi.py", "cli.py")))

    # 7. the build PC (only where the scripts are: the PC where IO Store is built)
    if args.scripts:
        sd = Path(args.scripts)
        runner = next(iter(sorted(sd.glob("Run-Step*.ps1"), reverse=True)), None)
        rt = runner.read_text(encoding="utf-8-sig") if runner else ""
        check("The step runner pauses IO Store from Intune (its service and its watchdog) before the self-tests and "
              "starts both again at the end, also when the run stops early; the package test is left out then",
              all(x in rt for x in ("function Suspend-RealPackage", "function Resume-RealPackage",
                                    "Disable-ScheduledTask -TaskPath $PkgTaskPath", "Enable-ScheduledTask -TaskPath $PkgTaskPath",
                                    "Stop-Service -Name $PkgService", "Start-Service -Name $PkgService",
                                    "if ($RealPkg) { Suspend-RealPackage }",
                                    "if ($Step2Ran) { if ($RealPkg) { Resume-RealPackage } else { Start-RealAgent } }",
                                    "if (-not $stop -and $FullRun -and $RealPkg)", "iostore_app.install', 'add'")),
              runner.name if runner else "no Run-Step script")
        check("IO Store from Intune is never removed by the runner (only a package for the test server is)",
              "$pkgInfo.Server -like 'https://*'" in rt and "$RealPkg = $true" in rt)
        rs = (sd / "Resume-IOStore.ps1")
        rst = rs.read_text(encoding="utf-8-sig") if rs.exists() else ""
        check("Resume-IOStore.ps1 starts IO Store on this PC again by hand (test agent stopped, the package's app, "
              "the service, its watchdog, a health check)",
              all(x in rst for x in ("Start-Service -Name $Service", "Enable-ScheduledTask -TaskPath $TaskPath",
                                     "iostore_app.install add", "health.json", "stop-now")))
        da = (sd / "Start-DevAgent.ps1")
        check("Start-DevAgent.ps1 points to Resume-IOStore.ps1 when IO Store from Intune is installed",
              da.exists() and "Resume-IOStore.ps1" in da.read_text(encoding="utf-8-sig"))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default="")
    p.add_argument("--scripts", default="")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
