"""Step 6s self-test: a window that is held (a click in it, Ctrl+S) never stops the server or the agent.

    python tests\\selftest_step6s.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only. A copy of the demo data is served by a server whose window output is never read (as a held
window), on a free port, then stopped; the demo data itself is not changed (one line "Step 6s self-test" is
added to its activity log). On this PC no window is opened and your PowerShell window is not changed.
"""

from __future__ import annotations

import argparse
import io
import logging
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server import console as server_console  # noqa: E402
from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

SRC = Path(__file__).resolve().parent.parent
REQUESTS = 1500          # about 100 KB of request lines: far more than a pipe (or a held window) takes in
NO_WINDOW = 0x08000000   # CREATE_NO_WINDOW: the test server gets no window (and can't change yours)


class HeldStream(io.TextIOBase):
    """A window that is held: writing waits until it is let go."""

    def __init__(self):
        self.free = threading.Event()
        self.text: list[str] = []

    def write(self, s):
        self.free.wait()
        self.text.append(s)
        return len(s)

    def flush(self):
        self.free.wait()


def stop_tree(proc: subprocess.Popen) -> None:
    """Stop the program and everything it started. On Windows the venv's python.exe is a small launcher that starts
    the real Python as its child: stopping only the launcher would leave the server running (Step 6s run)."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=60)
    else:
        proc.kill()
    try:
        proc.wait(30)
    except subprocess.TimeoutExpired:
        pass
    for f in (proc.stdout, proc.stderr):
        try:
            if f:
                f.close()
        except OSError:
            pass


def port_closed(port: int, seconds: float = 20) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
        except OSError:
            return True
        time.sleep(0.5)
    return False


def copy_data(src: Path, dst: Path) -> None:
    """The demo data folder without its database files, then the database: SQLite through its own backup (the demo
    server is writing to it: copying its files one by one could give a half-written copy), PostgreSQL row by row
    into a database of the copy's own."""
    import contextlib
    import json
    import sqlite3
    from iostore_server import pgmove
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("backups", "logs", "uploads", "*.tmp", "iostore.db*"))
    src_cfg = load(src)
    if src_cfg.uses_postgres:
        conf = json.loads((dst / "config.json").read_text(encoding="utf-8"))
        conf["database"] = ""                      # the copy gets a database of its own (IOSTORE_PG)
        (dst / "config.json").write_text(json.dumps(conf, indent=2) + "\n", encoding="utf-8")
        dst_cfg = load(dst)
        pgmove.copy_into_pg(Database(src_cfg), dst_cfg.db_target())
        return
    with contextlib.closing(sqlite3.connect(str(src / "iostore.db"), timeout=30)) as a, \
            contextlib.closing(sqlite3.connect(str(dst / "iostore.db"))) as b:
        a.backup(b)
    a.close()
    b.close()


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def queued_console(mod, name: str) -> None:
    """The window handler of the server or the agent: the caller never waits for a held window."""
    held = HeldStream()
    h = mod.QueuedConsole(held, size=500)
    h.setFormatter(logging.Formatter("%(message)s"))
    lg = logging.getLogger(f"selftest6s.{name}")
    lg.propagate = False
    lg.handlers = [h]
    lg.setLevel(logging.INFO)
    t0 = time.monotonic()
    for i in range(3000):
        lg.info("line %d", i)
    took = time.monotonic() - t0
    check(f"{name}: 3000 lines while its window is held take no time (nothing waits for the window)",
          took < 2.0, f"{took:.2f} s")
    held.free.set()
    h.drain(5.0)
    text = "".join(held.text)
    first = [x for x in text.splitlines() if x.startswith("line ")]
    check(f"{name}: once the window is let go, the waiting lines are written in order; the extra ones are left "
          "out and counted", first[:3] == ["line 0", "line 1", "line 2"] and "line(s) for this window were left out"
          in text and len(first) <= 502, f"{len(first)} lines written")


def quick_edit_in_new_window(src: Path, module: str) -> tuple[bool, str]:
    """In a new, hidden window: is QuickEdit off after the program turned it off? (Windows only)"""
    code = (f"import sys; sys.path.insert(0, {str(src)!r}); from {module} import console as c; "
            "done = c.no_quick_edit(); print('done=%s after=%s' % (done, c.quick_edit_on()))")
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0                                   # SW_HIDE
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                       creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=si)
    out = (r.stdout or r.stderr).strip()
    return "done=True after=False" in out, out[-200:]


def fake(args) -> int:
    demo = Database(load(args.data))
    sys.path.insert(0, args.agent_src)
    from iostore_agent import console as agent_console

    # 1. the server: a window that takes nothing in (its output is never read) and 1500 requests
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        data = Path(tmp) / "demo-6s"
        copy_data(Path(args.data), data)
        port = free_port()
        base = f"http://127.0.0.1:{port}"
        flags = NO_WINDOW if sys.platform == "win32" else 0
        proc = subprocess.Popen([sys.executable, "-m", "iostore_server", "run", "--data", str(data), "--port", str(port)],
                                cwd=str(SRC), stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags)
        try:
            up = False
            for _ in range(120):
                try:
                    urllib.request.urlopen(base + "/api/health", timeout=3).read()
                    up = True
                    break
                except Exception:  # noqa: BLE001 - not up yet
                    if proc.poll() is not None:
                        break
                    time.sleep(0.5)
            check("A server whose window takes nothing in starts", up, "" if up else f"ended with {proc.poll()}")
            answered, slowest, problem = 0, 0.0, ""
            if up:
                t0 = time.monotonic()
                for i in range(REQUESTS):
                    a = time.monotonic()
                    try:
                        urllib.request.urlopen(base + "/api/health", timeout=10).read()
                        answered += 1
                    except Exception as exc:  # noqa: BLE001
                        problem = f"request {i + 1}: {exc}"
                        break
                    slowest = max(slowest, time.monotonic() - a)
                total = time.monotonic() - t0
            check(f"... and answers all {REQUESTS} requests although none of its lines can be written (before Step 6s "
                  "it stopped answering after a few hundred, as the demo server did in the Step 6r run)",
                  answered == REQUESTS, f"{answered} answered, slowest {slowest:.2f} s" + (f"; {problem}" if problem else
                                                                                         f", {total:.1f} s in all"))
            try:
                with urllib.request.urlopen(base + "/signin", timeout=10) as r:
                    page = r.status
            except Exception as exc:  # noqa: BLE001
                page = str(exc)
            check("... and its pages still load", page == 200, str(page))
        finally:
            stop_tree(proc)
        check("The test server is stopped again (nothing of it is left running)", port_closed(port),
              f"port {port}")

    # 2. the window handlers of the server and the agent never make the caller wait
    queued_console(server_console, "Server")
    queued_console(agent_console, "Agent")
    cfg = server_console.uvicorn_log_config()
    check("Server: uvicorn's lines (each request) go through the same waiting line",
          all(h.get("()") == "iostore_server.console.QueuedConsole" for h in cfg["handlers"].values())
          and {"default", "access"} <= set(cfg["handlers"]), str(list(cfg["handlers"])))

    # 3. QuickEdit (click to select, which holds the program) is turned off in the server's and the agent's window
    if sys.platform == "win32":
        ok, out = quick_edit_in_new_window(SRC, "iostore_server")
        check("Server: in its window, a click no longer holds it (QuickEdit is turned off)", ok, out)
        ok, out = quick_edit_in_new_window(Path(args.agent_src), "iostore_agent")
        check("Agent: in its window, a click no longer holds it (QuickEdit is turned off)", ok, out)
    else:
        check("QuickEdit: nothing to do outside Windows, and no error", server_console.no_quick_edit() is False
              and agent_console.no_quick_edit() is False and server_console.quick_edit_on() is None)
    cli_s = (SRC / "iostore_server" / "cli.py").read_text(encoding="utf-8")
    cli_a = (Path(args.agent_src) / "iostore_agent" / "cli.py").read_text(encoding="utf-8")
    ag = (Path(args.agent_src) / "iostore_agent" / "agent.py").read_text(encoding="utf-8")
    t6d = (Path(__file__).resolve().parent / "selftest_step6d.py").read_text(encoding="utf-8")
    check("The server turns QuickEdit off when it starts, and writes its window through the waiting line",
          "no_quick_edit()" in cli_s and "log_config=uvicorn_log_config()" in cli_s and "QueuedConsole()" in cli_s)
    check("The agent does the same in its window (not as a service: it has no window)",
          "if not args.service:\n        from .console import no_quick_edit\n        no_quick_edit()" in cli_a
          and "ch = QueuedConsole()" in ag)
    check("The Step 6d laptop test opens the agent's window minimized and without taking the keyboard",
          "si.wShowWindow = 7" in t6d and "startupinfo=si" in t6d)
    return finish(demo, "Step 6s self-test A")


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="part", required=True)
    a = sub.add_parser("fake")
    a.add_argument("--base", default="")
    a.add_argument("--data", required=True)
    a.add_argument("--agent-src", required=True)
    a.add_argument("--app-src", default="")
    args = p.parse_args()
    return fake(args)


if __name__ == "__main__":
    sys.exit(main())
