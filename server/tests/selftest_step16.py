"""Self-test for Step 16 (5.0.0-rc.40): a progress bar, Cancel at once while an installer file downloads, and Open,
like the Microsoft Store.

    python tests/selftest_step16.py fake --agent-src <agent> --app-src <app> [--scripts C:\\IOStore\\scripts]

Nothing is installed, downloaded or started (a pretend download, a pretend Start menu, pretend app packages):

 - Progress: winget's "45 MB / 150 MB" is "Downloading 45 MB of 150 MB", its percent while an app package installs
   is "Installing 35%"; an installer file IT uploaded counts its download the same way. The IO Store app turns
   these words into a bar (filled to how far it is; moving while there is no number; still when animations are
   off), with Cancel next to it.
 - Cancel while an installer file downloads stops it at once (before: when the download had ended); the part
   downloaded is removed.
 - Open, like the Microsoft Store: an installed app (an IO Store app, or any app on the Installed page) has Open,
   which starts what the Start menu starts: an app package's app, or the Start menu shortcut named like the app or
   starting a program in its own folder; never an uninstaller, help or a web page. The person's IO Store app starts
   only an app package's app or a shortcut in the Start menu, as the person.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import types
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


def js_function(text: str, name: str) -> str:
    """The source of one function of the page's script (from "function name(" to its closing brace)."""
    start = text.find(f"function {name}(")
    if start < 0:
        return ""
    depth, i = 0, text.find("{", start)
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    return ""


def progress_part(args) -> None:
    sys.path.insert(0, args.agent_src)
    sys.path.insert(0, args.app_src)
    from iostore_agent.wingettext import Progress
    from iostore_app import personjob
    feeds = ["Found Contoso Board [Contoso.Board] Version 3.1\r\n", "  \u2588\u2588\u2588   45.0 MB / 150 MB\r",
             "Successfully verified installer hash\r\nStarting package install...\r\n", "  \u2588\u2588\u2588\u2588   35%\r",
             "  \u2588\u2588\u2588\u2588\u2588\u2588\u2588   70%\r\n", "Successfully installed\r\n"]
    for cls, who in ((Progress, "agent"), (personjob.Progress, "person's app")):
        p = cls()
        seen = []
        for f in feeds:
            p.feed(f)
            seen.append(p.text)
        check(f"Progress words ({who}): Downloading 45 MB of 150 MB, then Installing 35% and 70% when winget shows a "
              "percent (app packages); without one simply Installing",
              seen == ["Getting ready", "Downloading 45 MB of 150 MB", "Installing", "Installing 35%", "Installing 70%",
                       "Installing 70%"], json.dumps(seen))
    js = read(Path(args.app_src) / "iostore_app" / "ui" / "app.js")
    src = js_function(js, "progressPct")
    try:
        r = subprocess.run(["node", "-e", src + "; console.log(JSON.stringify(["
                            "'Downloading 45 MB of 150 MB','Downloading less than 1 MB of 2.0 GB','Downloading 1.5 GB of 3.0 GB',"
                            "'Installing 35%','Getting ready','Installing','Starting soon...','Updating...'].map(progressPct)))"],
                           capture_output=True, text=True, timeout=60)
        got = json.loads(r.stdout.strip() or "null")
    except (FileNotFoundError, ValueError, subprocess.TimeoutExpired):
        got = "no node"
    if got != "no node":
        check("The IO Store app's bar: filled to how far a download or an install is (45 of 150 MB is 30%), moving "
              "while there is no number (Getting ready, Installing, Starting soon)",
              got == [30, 0, 50, 35, None, None, None, None], json.dumps(got))
    css = read(Path(args.app_src) / "iostore_app" / "ui" / "app.css")
    check("The bar is drawn with the app's own colours, moves only by transform, and stands still when animations are "
          "off in Windows; the words and Cancel sit above it",
          ".pbar{" in css and "transform:scaleX(0)" in css and "@keyframes pslide" in css
          and ".pbar.ind .pfill{animation:none" in css and "function progressBox(" in js
          and js.count("progressBox(") >= 7 and "role: \"progressbar\"" in js)


def download_part(args) -> None:
    sys.path.insert(0, args.agent_src)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from iostore_agent import jobstop
    from iostore_agent.client import Client
    import hashlib
    data = os.urandom(3 * 256 * 1024 + 100)
    sha = hashlib.sha256(data).hexdigest()

    class Resp:
        def __init__(self, stop_after=None):
            self.left, self.headers, self.n, self.stop_after = data, {"Content-Length": str(len(data))}, 0, stop_after

        def read(self, size):
            self.n += 1
            if self.stop_after and self.n > self.stop_after:
                ev.set()
            out, self.left = self.left[:size], self.left[size:]
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    ev = threading.Event()
    tmp = Path(tempfile.mkdtemp(prefix="iostore-st16-"))
    try:
        c = Client("http://127.0.0.1:9", 1, Ed25519PrivateKey.generate())
        seen = []
        c._opener = types.SimpleNamespace(open=lambda req, timeout=None: Resp())
        size = c.download("/api/agent/file", {"sha256": sha}, tmp / "a.exe", sha, len(data) + 1,
                          on_progress=lambda done, total: seen.append((done, total)))
        check("An installer file's download tells how far it is (the IO Store app shows Downloading 1 MB of 2 MB)",
              size == len(data) and seen[-1] == (len(data), len(data)) and len(seen) == 4
              and (tmp / "a.exe").read_bytes() == data, json.dumps(seen))
        c._opener = types.SimpleNamespace(open=lambda req, timeout=None: Resp(stop_after=1))
        jobstop.use(ev)
        try:
            c.download("/api/agent/file", {"sha256": sha}, tmp / "b.exe", sha, len(data) + 1)
            stopped = False
        except jobstop.JobCancelled:
            stopped = True
        finally:
            jobstop.use(None)
        check("Cancel while an installer file downloads stops it at once (not when it has ended); the part downloaded "
              "is removed", stopped and not (tmp / "b.exe").exists() and not (tmp / "b.exe.part").exists())
        wk = read(Path(args.agent_src) / "iostore_agent" / "work.py")
        check("The install job shows the download of an installer file as Downloading ... of ...",
              "on_progress=lambda done, total: self._set_progress(" in wk)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def open_part(args) -> None:
    sys.path.insert(0, args.app_src)
    from iostore_app import appopen
    menu = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"
    mine = "C:\\Users\\asha\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"

    def lnk(path, target):
        name = path.rsplit("\\", 1)[1][:-4]
        from iostore_app import appicons
        return (path, appicons.plain(name), target)
    entries = [
        lnk(menu + "\\Brother\\iPrint&Scan\\Brother iPrint&Scan.lnk", "C:\\Program Files (x86)\\Brother\\iPrint&Scan\\Brother iPrint&Scan.exe"),
        lnk(menu + "\\Brother\\iPrint&Scan\\Uninstall Brother iPrint&Scan.lnk", "C:\\Program Files (x86)\\Brother\\iPrint&Scan\\unins000.exe"),
        lnk(menu + "\\Git\\Git Bash.lnk", "C:\\Program Files\\Git\\git-bash.exe"),
        lnk(menu + "\\Git\\Git Release Notes.lnk", "C:\\Program Files\\Git\\ReleaseNotes.html"),
        lnk(menu + "\\Python 3.14\\Python 3.14 (64-bit).lnk", "C:\\Program Files\\Python314\\python.exe"),
        lnk(menu + "\\Python 3.14\\Python 3.14 Manuals (64-bit).lnk", "C:\\Program Files\\Python314\\Doc\\html\\index.html"),
        lnk(menu + "\\Contoso\\Contoso Website.lnk", "C:\\Program Files\\Contoso\\site.url"),
        lnk(mine + "\\Postman\\Postman.lnk", "C:\\Users\\asha\\AppData\\Local\\Postman\\Postman.exe"),
        lnk(menu + "\\Other Tool.lnk", "C:\\Program Files\\Other\\other.exe"),
    ]
    cases = {
        "Brother iPrint&Scan": appopen.pick(["Brother iPrint&Scan"], ["C:\\Program Files (x86)\\Brother\\iPrint&Scan"], entries),
        "Git": appopen.pick(["Git"], ["C:\\Program Files\\Git"], entries),
        "Python": appopen.pick(["Python 3.14.2 (64-bit)"], ["C:\\Program Files\\Python314"], entries),
        "Postman": appopen.pick(["Postman"], [], entries),
        "Contoso": appopen.pick(["Contoso"], ["C:\\Program Files\\Contoso"], entries),
        "Runtime": appopen.pick(["Microsoft Visual C++ 2015-2022 Redistributable (x64)"], ["C:\\Program Files\\VC"], entries),
    }
    want = {"Brother iPrint&Scan": entries[0][0], "Git": entries[2][0], "Python": entries[4][0], "Postman": entries[7][0],
            "Contoso": "", "Runtime": ""}
    check("Open starts what the Start menu starts: the shortcut named like the app, else one that starts a program in "
          "its folder (Git: Git Bash); never an uninstaller, help, release notes or a web page; nothing for an app "
          "with no Start menu entry (a runtime)", cases == want,
          json.dumps({k: v.rsplit("\\", 1)[-1] for k, v in cases.items()}))
    pk = types.SimpleNamespace(
        read_manifest=lambda root: {"apps": [{"id": "Hidden", "listed": False}, {"id": "Claude", "listed": True}]},
        parse_full=lambda full: {"family_name": "Claude_pzs8sxrjxfjjc"} if full.startswith("Claude_") else None)
    t1 = appopen.package_target("C:\\Program Files\\WindowsApps\\Claude_19.9903.1.0_x64__pzs8sxrjxfjjc", pk)
    check("An app package opens its app the way the Start menu does (shell:AppsFolder, its family name and app)",
          t1 == "shell:AppsFolder\\Claude_pzs8sxrjxfjjc!Claude", t1)
    ok = [appopen.allowed(menu + "\\Git\\Git Bash.lnk", [menu], isfile=lambda p: True),
          appopen.allowed(mine + "\\Postman\\Postman.lnk", [menu, mine], isfile=lambda p: True),
          appopen.allowed(menu + "\\Gone.lnk", [menu], isfile=lambda p: False)]
    refused = [appopen.allowed(x, [menu], isfile=lambda p: True) for x in (
        "C:\\Windows\\System32\\cmd.exe", menu + "\\..\\..\\evil.lnk", "C:\\Temp\\Git Bash.lnk", menu + "\\Git\\run.bat",
        "shell:AppsFolder\\Microsoft.WindowsCalculator!App", "shell:AppsFolder\\..\\x", "\\\\server\\share\\a.lnk")]
    good = appopen.allowed("shell:AppsFolder\\Claude_pzs8sxrjxfjjc!Claude", [menu])
    check("The person's IO Store app starts only a shortcut inside the Start menu or an app package's app: never a "
          "program, a script, a path that climbs out, a network path or another folder",
          ok == [True, True, False] and good and refused == [False] * 7, json.dumps([ok, good, refused]))


def files_part(args) -> None:
    agent = Path(args.agent_src) / "iostore_agent"
    app = Path(args.app_src) / "iostore_app"
    aa, wk, win, js = read(agent / "appapi.py"), read(agent / "work.py"), read(app / "window.py"), read(app / "ui" / "app.js")
    check("The agent says which apps can be opened (the Store, the app's page, the Installed page) and what to start; "
          "an app the person does not have on their list is refused; it looks again after an install or update",
          'b["open"] = ' in aa and 'a["open"] = ' in aa and '"open_target": AppApi.op_open_target' in aa
          and "not on this laptop's list" in aa and "def open_target(" in wk and "self.forget_open()" in wk)
    check("The IO Store app has Open next to Installed (the app's page, the Store, the Installed page, also for apps "
          "that are not from the IO Store); it starts it as the person, after its own check",
          js.count("openBtn(") >= 3 and '"open_app"' in js and "def open_app(" in win
          and "appopen.allowed(target" in win and 'subprocess.Popen(["explorer.exe", target]' in win
          and "os.startfile(target)" in win)
    html = read(app / "ui" / "index.html")
    check("Ctrl+E goes to the search box (it was Ctrl+K); the box shows Ctrl E",
          "<kbd>Ctrl E</kbd>" in html and "<kbd>Ctrl K</kbd>" not in html
          and '(e.key === "e" || e.key === "E")' in js and 'e.key === "k"' not in js)
    check("The changed files are plain ASCII",
          all(all(ord(c) < 128 for c in t) for t in (aa, wk, win, js, read(app / "appopen.py"), read(app / "ui" / "app.css"),
                                                     read(agent / "client.py"), read(agent / "wingettext.py"))))


def fake(args) -> int:
    progress_part(args)
    download_part(args)
    open_part(args)
    files_part(args)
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
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--app-src", default=str(ROOT.parent / "app"))
    p.add_argument("--package-src", default="")
    p.add_argument("--scripts", default="")
    args = p.parse_args()
    os.environ.setdefault("IOSTORE_SELFTEST", "1")
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
