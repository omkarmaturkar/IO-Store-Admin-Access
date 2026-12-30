"""Step 6i self-test: the new look and layout of the IO Store app and the admin panel, and the new app icon.

    python tests\\selftest_step6i.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only. It reads the page files and asks the demo server: the store list the laptop gets (with how often an
app was installed, when it was added and its size, still without install details), the app's new pages (an app's
own page, Now, Popular and New rows, admin time in three steps, request tabs with steps), the panel's new frame
(top bar with search, grouped menu, side panel, Overview first, Approvals with details), the Midnight star
background and the new app icon. Nothing is changed.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import store  # noqa: E402
import panelsrc  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

WEB = Path(__file__).resolve().parent.parent / "iostore_server" / "web"
SECRET_KEYS = {"install_args", "setup_commands", "cleanup_commands", "uninstall_commands", "file_sha256"}


def ico_sizes(raw: bytes) -> list[int]:
    """The picture sizes inside a Windows .ico file (0 in the file means 256)."""
    if len(raw) < 6 or raw[:4] != b"\0\0\1\0":
        return []
    count = struct.unpack("<H", raw[4:6])[0]
    return sorted((raw[6 + 16 * i] or 256) for i in range(count) if len(raw) >= 6 + 16 * (i + 1))


def get(url: str) -> tuple[int, dict, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.status, dict(r.headers), r.read()
    except Exception as exc:  # noqa: BLE001
        return 0, {}, str(exc).encode()


def fake(args) -> int:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent import appapi

    cfg = load(args.data)
    db = Database(cfg)
    base = args.base.rstrip("/")
    app_ui = Path(args.app_src) / "iostore_app" / "ui"

    # ---------------------------------------------------------------- the store list for the laptop
    cat = store.catalog_for_agent(db)
    ok_keys = all(isinstance(a.get("installs"), int) and "added_utc" in a and "file_size" in a for a in cat)
    check("The laptop's store list says how often each app was installed, when it was added and its size",
          bool(cat) and ok_keys, f"{len(cat)} app(s)")
    check("...and still no install details (options, commands, the installer's fingerprint)",
          all(not (SECRET_KEYS & set(a)) for a in cat))
    raw = {"id": 5, "name": "X", "installs": "7", "added_utc": "2026-01-01T00:00:00Z", "file_size": -3, "source": "winget",
           "winget_id": "X.X", "publisher": None}
    one = appapi._app(raw) or {}
    two = appapi._app({"id": 6, "name": "Y", "installs": 12, "file_size": 4096}) or {}
    check("The agent keeps those three, cleans bad values, and passes no source or install options to the app",
          one.get("installs") == 0 and one.get("file_size") is None and one.get("added_utc") == "2026-01-01T00:00:00Z"
          and "source" not in one and two.get("installs") == 12 and two.get("file_size") == 4096
          and two.get("added_utc") == "" and "source" not in appapi.APP_KEYS, f"{one} / {two}")

    # ---------------------------------------------------------------- the IO Store app
    js = (app_ui / "app.js").read_text(encoding="utf-8")
    css = (app_ui / "app.css").read_text(encoding="utf-8")
    html = (app_ui / "index.html").read_text(encoding="utf-8")
    check("App: a tile opens the app's own page (what it is, how it installs, its details, your requests for it)",
          "PAGES.app = {" in js and "function openApp(" in js and "About this app" in js and "How it installs" in js
          and "Your requests for it" in js and "function opener(" in js)
    check("App: the Store starts with Now (installs, waiting requests, admin time), then Popular and New, then every "
          "app with a sort",
          "function drawNow(" in js and "Popular at Info Origin" in js and "New in the IO Store" in js
          and '["popular", "Most popular"]' in js and "function storeSignature(" in js)
    check("App: admin time is asked on one screen (how long, why, Ask IT; rc.53, it was three steps) and still sends "
          "the same request",
          'class: "stepper"' not in js and '"Check and send"' not in js and '"How long do you need admin rights?"' in js
          and '"What do you need it for?"' in js and 'call("request_admin", chosen, text, extra || {})' in js)
    check("App: My requests has two tabs and every request shows its steps (asked, IT decided, installed)",
          "function requestSteps(" in js and '"Waiting and in progress"' in js and 'role: "tablist"' in js)
    check("App: text from the server is never shown as HTML (one innerHTML, for the built-in icons only)",
          js.count("innerHTML") == 1 and "t.innerHTML = '<svg" in js)
    check("App: Midnight star in dark mode (a still star sky, a few slow twinkles, none when animations are off) and "
          "the same blue in both modes",
          html.count("<i></i>") == 8 and ".backdrop::before" in css and "@keyframes twinkle" in css
          and "prefers-reduced-motion:reduce" in css and "--bg:#05060A" in css)
    check("App: the page files are plain ASCII", all(all(ord(c) < 128 for c in t) for t in (js, css, html)))
    check("App: the light edge of the glass stays inside each box, so no box (like a dialog) shows scrollbars it does not need",
          ".glass::after,.card::after{content:\"\";position:absolute;inset:0;" in css and "inset:-1px" not in css
          and ".dialog.glass::after{content:none}" in css)

    # ---------------------------------------------------------------- the admin panel
    ph = (WEB / "panel.html").read_text(encoding="utf-8")
    sh = (WEB / "signin.html").read_text(encoding="utf-8")
    pj = (WEB / "assets" / "panel.js").read_text(encoding="utf-8")
    pc = (WEB / "assets" / "app.css").read_text(encoding="utf-8")
    # the panel is React (src/server/panel-src): panel.html and signin.html only hold <div id="root"> and the script
    src = panelsrc.source()
    shell = panelsrc.file("shell/App.tsx") + panelsrc.file("shell/Search.tsx")
    signin = panelsrc.file("signin.tsx")
    ids = ("gsearch", "gresults", "topRefresh", "tWaiting", "tAlerts", "meBtn", "meMenu", "meName", "meRole", "initials",
           "signout", "darkBtn", "lightBtn", "nWaiting", "nAdmin", "nAlerts", "demoBanner", "view", "main")
    navs = re.findall(r'\{ (?:group: "[^"]+", )?key: "([a-z]+)", href: "#/', shell)
    check("Panel: a top bar with one search (Ctrl K), Waiting and Alerts, and your name with Sign out; the menu in groups",
          all(f'id="{i}"' in shell or f'"{i}"' in shell for i in ids)
          and len(re.findall(r'\{ group: "[^"]+", key: "[a-z]+", href: "#/', shell)) == 4
          and 'className="navgrp"' in shell and "Ctrl K" in shell and 'id="root"' in ph
          and sorted(navs) == sorted(["overview", "approvals", "adminnow", "alerts", "users", "devices", "activity", "store",
                                      "settings", "itactivity"]), ",".join(navs))      # IT activity: rc.44, IT owners only
    check("Panel: the search asks people, laptops and IO Store apps, and keyboard keys move in the results",
          "function runSearch(" in shell and "/api/admin/people?q=" in shell and "/api/admin/devices?filter=all&q=" in shell
          and '"ArrowDown"' in shell and "aria-activedescendant" in shell)
    check("Panel: a laptop or a person opens in a side panel from the lists (Ctrl-click still opens the full page)",
          "openDrawer(" in src and "e.ctrlKey || e.metaKey" in src and "Open the laptop page" in src
          and "Open the person page" in src)
    check("Panel: Overview starts with Needs your action; Approvals shows the picked request with the person, the "
          "laptop's health and earlier requests",
          "Needs your action" in panelsrc.file("pages/Overview.tsx") and "function Pane(" in panelsrc.file("pages/Approvals.tsx")
          and "Earlier requests (30 days)" in src and "params.r" in panelsrc.file("pages/Approvals.tsx"))
    check("Panel: text from the server is never shown as HTML (React shows it as text; no innerHTML in the panel's code)",
          src and "dangerouslySetInnerHTML" not in src and "innerHTML" not in src)
    check("Panel: the same Midnight star background and glass; the sign-in form is glass",
          ph.count("<i></i>") == 8 and sh.count("<i></i>") == 8 and 'className="card signform"' in signin
          and src.count('<div className="backdrop" aria-hidden="true"><i /><i /><i /><i /><i /><i /><i /><i /></div>') >= 1
          and '<div className="backdrop" aria-hidden="true"><i /><i /><i /><i /><i /><i /><i /><i /></div>' in signin
          and ".backdrop::before" in pc and "@keyframes twinkle" in pc and "--bg:#05060A" in pc)
    check("Panel: the page files are plain ASCII", all(all(ord(c) < 128 for c in t) for t in (ph, sh, pj, pc))
          and panelsrc.ascii_only())
    check("Panel: the glass edge stays inside each box; boxes that scroll by themselves have none; a 1280-wide screen "
          "gets a narrower menu and tighter tables, so nothing scrolls sideways",
          "inset:-1px" not in pc and ".card.waitpane::after,.sidein::after{content:none}" in pc
          and "@media (max-width:1400px){.side{flex-basis:252px" in pc)
    st, hdr, body = get(base + "/signin")
    text = body.decode("utf-8", "replace")
    st2, _, sjs = get(base + "/assets/signin.js")
    check("Panel: the server sends the new sign-in page", st == 200 and "/assets/signin.js" in text and 'class="backdrop"' in text
          and st2 == 200 and b"signform" in sjs, str(st))

    # ---------------------------------------------------------------- the app icon (from the Info Origin logo)
    ico = app_ui / "io-store.ico"
    sizes = ico_sizes(ico.read_bytes()) if ico.is_file() else []
    winbits = (Path(args.app_src) / "iostore_app" / "winbits.py").read_text(encoding="utf-8")
    old_refs = [p.name for p in (Path(args.app_src) / "iostore_app").glob("*.py") if "iostore.ico" in p.read_text(encoding="utf-8")]
    check("The new app icon has every size Windows asks for (16 to 256), under a new file name so shortcuts show it",
          sizes == [16, 20, 24, 32, 40, 48, 64, 96, 128, 256] and 'ICON = UI / "io-store.ico"' in winbits and not old_refs,
          f"{sizes} {old_refs}")
    st, hdr, body = get(base + "/favicon.ico")
    w, hgt = struct.unpack(">II", body[16:24]) if body[:8] == b"\x89PNG\r\n\x1a\n" and len(body) > 24 else (0, 0)
    check("The panel's browser-tab icon is the new icon (32 x 32)", st == 200 and (w, hgt) == (32, 32), f"{st} {w}x{hgt}")
    return finish(db, "Step 6i self-test A")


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
