"""Step 6k self-test: Check next to the winget ID reads winget's answer right; the app's search has one focus ring.

    python tests\\selftest_step6k.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Two things were wrong in Step 6j: the laptop kept only the last 12 lines of what "winget show" printed, so the
app's name (on the first line) was lost ("Found: undefined"); and "winget show --scope machine" ends with 0 also
when no installer fits, so Postman was said to install for everyone. Here the laptop's check runs against a
made-up winget that prints what the real one prints. Nothing is changed on this PC.
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import sys
import threading
import time
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
import panelsrc  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"

# what "winget show --id Postman.Postman --exact" prints (shortened release notes), and the end with --scope
SHOW = """Found Postman [Postman.Postman]
Version: 12.31.7
Publisher: Postman
Publisher Url: https://www.postman.com
Publisher Support Url: https://www.postman.com/support
Author: Postman, Inc.
Moniker: postman
Description:
  Postman is an API platform for building and using APIs. Postman simplifies each step of the API lifecycle
  and streamlines collaboration so you can create better APIs faster.
Homepage: https://www.postman.com
License: Proprietary
License Url: https://www.postman.com/legal/terms
Privacy Url: https://www.postman.com/legal/privacy-policy
Copyright: Copyright (c) Postman, Inc.
Release Notes:
  - Fixed an issue where the Version: field of a collection was shown twice
  - Improved performance of large collections
  - Fixed sign-in with SSO on some networks
  - Fixed a crash when a response was very large
  - Other fixes
Release Notes Url: https://www.postman.com/release-notes/postman-app
Tags:
  api
  api-client
  developer-tools
  http
  rest
Installer:
"""
FOUND = "  Installer Type: exe\n  Installer Url: https://dl.pstmn.io/download/version/12.31.7/win64\n" \
        "  Installer SHA256: 0123\n  Release Date: 2026-12-01\n"
NONE = "  No applicable installer found; see logs for more details.\n"


def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    from iostore_agent import wingettext

    cfg = load(args.data)
    db = Database(cfg)

    # the laptop's own check (winact.check_winget), run with a made-up winget: winact itself needs Windows, so the
    # function is taken from its source and given what it uses
    src = (Path(args.agent_src) / "iostore_agent" / "winact.py").read_text(encoding="utf-8")
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "check_winget")
    whole = [n for n in ast.parse(src).body if isinstance(n, ast.Assign)
             and getattr(n.targets[0], "id", "") in ("WHOLE", "SHOW_WHOLE")]
    calls = []

    def run(cmd, timeout, on_output=None, keep=12):
        """like winact._run: the output comes back trimmed to its last `keep` lines"""
        calls.append((cmd, keep))
        scope = cmd[cmd.index("--scope") + 1] if "--scope" in cmd else ""
        if cmd[1] == "search":
            text = ("Name    Id            Version Source\n--------------------------------------\n" +
                    "".join(f"{'Tool' + str(i):<8}{'Some.Tool' + str(i):<14}{'1.' + str(i):<8}winget\n" for i in range(20)))
        elif cmd[3] != "Postman.Postman":
            return wingettext.WINGET_NO_PACKAGE, "No package found matching input criteria."
        else:
            text = SHOW + (NONE if scope == "machine" else FOUND)
        lines = [x.strip() for x in text.splitlines() if x.strip()]
        return 0, "\n".join(lines[-keep:])
    ns = {"time": time, "find_winget": lambda: "winget.exe", "_run": run, "parse_show": wingettext.parse_show,
          "installer_in": wingettext.installer_in, "parse_search": wingettext.parse_search,
          "problem_of": wingettext.problem_of, "WINGET_NO_PACKAGE": wingettext.WINGET_NO_PACKAGE}
    exec(compile(ast.Module(body=whole + [fn], type_ignores=[]), "winact.py", "exec"), ns)
    res = ns["check_winget"]("Postman.Postman")
    check("Check reads all of what winget show prints: Postman, its exact ID, version and publisher (not 'undefined')",
          res.get("found") is True and res.get("name") == "Postman" and res.get("id") == "Postman.Postman"
          and res.get("version") == "12.31.7" and res.get("publisher") == "Postman" and res.get("installer_type") == "exe"
          and all(k >= 100 for _c, k in calls), f"{res} {[k for _c, k in calls]}")
    check("winget show --scope machine ends with 0 but finds no installer: Postman installs only for one person",
          res.get("everyone") is False and res.get("person") is True, f"{res.get('everyone')} {res.get('person')}")
    calls.clear()
    miss = ns["check_winget"]("Postmann.Postman")
    check("A wrong ID: not found, and the IDs winget knows come back from the whole search table",
          miss.get("found") is False and miss.get("problem") == "no_package" and len(miss.get("suggestions") or []) == 8
          and miss["suggestions"][0]["id"] == "Some.Tool0", f"{miss}")
    check("Who it installs for, from winget's words: an installer shown, 'no applicable installer', or not known",
          wingettext.installer_in(SHOW + FOUND) is True and wingettext.installer_in(SHOW + NONE) is False
          and wingettext.installer_in("Gefunden Postman [Postman.Postman]\nInstallationsprogramm:") is None)

    # account names: an Entra ID group in Administrators made Windows ask the network for a name every few seconds
    # (20 to 120 seconds each time), so the agent's main loop stopped answering. Run the real code with a made-up
    # Windows whose lookups are slow or fail.
    ws = (Path(args.agent_src) / "iostore_agent" / "winsys.py").read_text(encoding="utf-8")
    tree = ast.parse(ws)
    want_f = {"_known_name", "_look_up", "_ask_windows", "_sid_name"}
    want_a = {"NAME_KEEP_SECONDS", "NAME_MISS_SECONDS", "NAME_WAIT_SECONDS", "_names", "_asking", "_names_lock"}
    nodes = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in want_f)
             or (isinstance(n, (ast.Assign, ast.AnnAssign)) and
                 getattr(n.targets[0] if isinstance(n, ast.Assign) else n.target, "id", "") in want_a)]
    asked = []

    class WinError(Exception):
        pass

    def lookup(_none, sid):
        asked.append(sid)
        if sid == "S-1-12-1-111":          # an Entra ID group: Windows asks the network, then gives up
            time.sleep(1.0)
            raise WinError("not found")
        return ("OmkarMaturkar", "AzureAD", 1)
    wns = {"time": time, "threading": threading, "concurrent": concurrent, "pywintypes": types.SimpleNamespace(error=WinError),
           "win32security": types.SimpleNamespace(LookupAccountSid=lookup, ConvertStringSidToSid=lambda t: t),
           "identity_for_sid": lambda t: {"upn": "", "display_name": ""}, "_sid_text": lambda x: x}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), "winsys.py", "exec"), wns)
    wns["NAME_WAIT_SECONDS"] = 0.3
    t0 = time.monotonic()
    first = wns["_sid_name"]("S-1-12-1-111")
    waited = time.monotonic() - t0
    time.sleep(1.2)
    later = [wns["_sid_name"]("S-1-12-1-111") for _ in range(5)]
    names = [wns["_sid_name"]("S-1-12-1-222") for _ in range(5)]
    check("A name Windows must ask the network for is waited for a moment only, then kept: the agent never stops for "
          "it again (asked once, not every few seconds)",
          waited < 0.8 and first == "S-1-12-1-111" and later == ["S-1-12-1-111"] * 5
          and names == ["AzureAD\\OmkarMaturkar"] * 5 and asked.count("S-1-12-1-111") == 1
          and asked.count("S-1-12-1-222") == 1, f"{waited:.2f}s {asked}")
    agent_py = (Path(args.agent_src) / "iostore_agent" / "agent.py").read_text(encoding="utf-8")
    check("The quick check (every 5 seconds) reads only who is in Administrators, never their names; name lookups run "
          "in background threads that never hold up the agent's stop",
          "def administrator_sids() -> set[str]:" in ws and 'getattr(self.collector.w, "administrator_sids", None)' in agent_py
          and "daemon=True" in ws and "ThreadPoolExecutor" not in ws)
    d6 = (Path(__file__).resolve().parent / "selftest_step6d.py").read_text(encoding="utf-8")
    check("The 6d B self-test ends an agent that does not stop when asked (so it can't keep the app's pipe)",
          '"taskkill", "/F", "/T", "/PID", str(pid)' in d6)

    pj = panelsrc.source()           # the panel's React source (src/server/panel-src)
    check("The panel never shows 'Found: undefined', and says so when winget did not say who it installs for",
          "dt.name || dt.id || v.wid.trim()" in pj and "winget did not say who it installs for" in pj
          and "dt.everyone === false && dt.person === true" in pj)
    css = (Path(args.app_src) / "iostore_app" / "ui" / "app.css").read_text(encoding="utf-8")
    js = (Path(args.app_src) / "iostore_app" / "ui" / "app.js").read_text(encoding="utf-8")
    check("The app page: Details stays in view on the right, your requests sit under both columns (no empty column); an app "
          "only for you is never described as installing 'for this laptop'",
          'h("div", { class: "stack appside" },' in js and "function requestMini(r)" in js
          and ".cols>.appside{position:sticky;top:0}" in css
          and 'a.for_person ? "It installs in the background, without admin rights. You can keep working."' in js
          and 'a.for_person ? " only for you, into your own profile, in the background.' in js)
    check("The IO Store app shows Install again (not Why) once IT changed how a failed app installs",
          '!r.ok && !lastUn && !r.fixed' in js and "r.ok || r.fixed ||" in js and "!lastReq.fixed" in js)
    check("The IO Store app's search: one soft focus ring on the pill, no square outline around the text inside it",
          ".io .gsearch input:focus-visible,.io .gsearch input:focus{outline:0;box-shadow:none}" in css
          and ".gsearch:focus-within{box-shadow:inset 0 1px 0 var(--ghi),0 0 0 1.5px var(--acc),0 0 0 5px var(--as)" in css)
    agent_text = src + ws + agent_py + (Path(args.agent_src) / "iostore_agent" / "wingettext.py").read_text(encoding="utf-8")
    check("The changed files are plain ASCII", all(ord(ch) < 128 for ch in agent_text + pj + css + js))
    return finish(db, "Step 6k self-test A")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", required=True)
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", required=True)
    return fake(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
