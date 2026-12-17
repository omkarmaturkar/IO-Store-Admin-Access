"""Step 6r self-test: the agent always starts, also when another program holds one of its files for a moment.

    python tests\\selftest_step6r.py fake --base http://127.0.0.1:8601 --data C:\\IOStore\\dev\\demo-data
           --agent-src C:\\IOStore\\src\\agent --app-src C:\\IOStore\\src\\app

Part A only. Everything runs in throw-away folders; the real agent and its data are not touched (one line
"Step 6r self-test" is added to the demo data's activity log).
"""

from __future__ import annotations

import argparse
import logging
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from iostore_server.config import load  # noqa: E402
from iostore_server.db import Database  # noqa: E402
from selftest_step2 import check  # noqa: E402
from selftest_step4 import finish  # noqa: E402

TESTS = Path(__file__).resolve().parent


class Busy:
    """Makes reading (or replacing) one file fail with 'in use by another program' a set number of times."""

    def __init__(self, target: Path, times: int):
        self.target, self.left, self.calls = target, times, 0

    def hit(self, path) -> bool:
        if Path(path) == self.target and self.left > 0:
            self.left -= 1
            self.calls += 1
            return True
        return False


def fake(args) -> int:
    demo = Database(load(args.data))
    sys.path.insert(0, args.agent_src)
    from iostore_agent import cli, local
    from iostore_agent.local import AgentFiles

    local.BUSY_WAIT = 0.01           # the real wait is a quarter second, 20 times
    real_read_text, real_read_bytes, real_replace = Path.read_text, Path.read_bytes, local.os.replace
    log = logging.getLogger("iostore")

    def patch(busy: Busy, replace_busy: Busy | None = None):
        def read_text(self, *a, **k):
            if busy.hit(self):
                raise PermissionError(32, "The process cannot access the file because it is being used by another "
                                          "process", str(self))
            return real_read_text(self, *a, **k)

        def read_bytes(self):
            if busy.hit(self):
                raise PermissionError(32, "in use", str(self))
            return real_read_bytes(self)

        def replace(src, dst):
            if replace_busy is not None and replace_busy.hit(src):
                raise PermissionError(32, "in use", str(src))
            return real_replace(src, dst)
        Path.read_text, Path.read_bytes, local.os.replace = read_text, read_bytes, replace

    def unpatch():
        Path.read_text, Path.read_bytes, local.os.replace = real_read_text, real_read_bytes, real_replace

    with tempfile.TemporaryDirectory() as tmp:
        files = AgentFiles(Path(tmp) / "agent").ensure()
        files.save_state({"admin": {"running": True, "sid": "S-1-12-1-6"}, "policy": {"version": 3}})

        # 1. state.json held for a moment (the self-test had just written it): read, not treated as damaged
        busy = Busy(files.state_path, 6)
        patch(busy)
        try:
            out = files.check_and_repair()
            st = files.state()
        finally:
            unpatch()
        check("state.json held by another program for a moment: the agent waits and reads it (not 'damaged')",
              not [o for o in out if o[1] == "state"] and st.get("admin", {}).get("running") is True
              and not files.state_path.with_name("state.json.bad").exists(), f"{busy.calls} busy reads; {out}")

        # 2. held for longer than the wait: the start-up check does not stop the agent and does not throw it away
        busy = Busy(files.state_path, 10_000)
        patch(busy)
        err = None
        try:
            out = files.check_and_repair()
        except Exception as exc:  # noqa: BLE001
            err = exc
        finally:
            unpatch()
        check("state.json held for a long time: the start-up check goes on, and the state is kept (running admin "
              "time is not forgotten)", err is None and files.state().get("admin", {}).get("running") is True,
              repr(err) if err else str(out))

        # 3. damaged, and it can't be put aside: reported as a failed repair, never an error that stops the agent
        files.state_path.write_text("{damaged", encoding="utf-8")
        rb = Busy(files.state_path, 10_000)
        patch(Busy(Path("/nothing"), 0), rb)
        err = None
        try:
            out = files.check_and_repair()
        except Exception as exc:  # noqa: BLE001
            err = exc
        finally:
            unpatch()
        check("A damaged state.json that can't be put aside is reported as a failed repair (the agent still starts)",
              err is None and ("failed", "state") in [(o[0], o[1]) for o in out], repr(err) if err else str(out))
        out = files.check_and_repair()
        check("... and once it can, it is put aside and the agent starts with the last good copy or a fresh one",
              [(o[0], o[1]) for o in out] == [("repaired", "state")] and files.state_path.with_name("state.json.bad").exists())

        # 4. the identity files held for a moment: not 'damaged', nothing is replaced from the copy
        files.save_config({"device_id": 7, "server_url": "https://127.0.0.1:8600", "name": "SELFTEST-6R"})
        files.key_path.write_bytes(_new_key())
        files.backup_identity()
        before = files.config_path.read_bytes()
        busy = Busy(files.config_path, 5)
        patch(busy)
        try:
            out = files.check_and_repair()
        finally:
            unpatch()
        check("agent.json held for a moment: read after the wait, not replaced from the copy",
              not [o for o in out if o[1] == "identity"] and not files.config_path.with_name("agent.json.bad").exists()
              and files.config_path.read_bytes() == before, str(out))
        busy = Busy(files.config_path, 10_000)
        patch(busy)
        try:
            out = files.check_and_repair()
        finally:
            unpatch()
        check("agent.json held for a long time: left alone (checked again at the next start), not called damaged",
              not [o for o in out if o[1] == "identity"] and files.config_path.read_bytes() == before, str(out))

        # 5. a stop request left from an earlier agent does not stop the next one
        files.stop_path.write_text("stop\n", encoding="utf-8")
        old = time.time() - 30
        import os
        os.utime(files.stop_path, (old, old))
        removed = files.clear_old_stop(time.time())
        check("A stop-now left from an earlier agent is removed when the next agent starts", removed and not
              files.stop_path.exists())
        started = time.time() - 5
        files.stop_path.write_text("stop\n", encoding="utf-8")
        check("... but a stop-now written after it started is kept (and stops it)",
              not files.clear_old_stop(started) and files.take_stop() and not files.stop_path.exists())

        # 6. an agent that can't start says why in agent.log, and ends with code 70
        class Broken:
            def __init__(self, *a, **k):
                raise RuntimeError("SELFTEST-6R start problem")
        import iostore_agent.agent as agent_mod
        real_agent = agent_mod.Agent
        agent_mod.Agent = Broken
        try:
            code = cli.cmd_run(SimpleNamespace(data=str(files.dir), service=True))
        finally:
            agent_mod.Agent = real_agent
            for h in list(log.handlers):
                h.close()
                log.removeHandler(h)
        text = (files.log_dir / "agent.log").read_text(encoding="utf-8", errors="replace")
        check("An agent that can't start writes why in agent.log and ends with code 70 (a service starts it again)",
              code == 70 and "The agent could not start" in text and "SELFTEST-6R start problem" in text, f"code {code}")

    # 7. the laptop self-tests
    t5 = (TESTS / "selftest_step5.py").read_text(encoding="utf-8")
    t6d = (TESTS / "selftest_step6d.py").read_text(encoding="utf-8")
    check("Step 5 B: when Windows refuses to start the pretend program for a moment, it is tried again (no crash)",
          "for attempt in range(10):" in t5 and "except OSError as exc:" in t5 and "refused.get(\"systemreset.exe\"" in t5)
    check("Step 6d B: an agent that does not come up is explained (exit code, agent.log) and started once more",
          "def why_not(proc):" in t6d and "note += \"; started once more: \"" in t6d
          and "proc.poll() is not None" in t6d)
    return finish(demo, "Step 6r self-test A")


def _new_key() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption())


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
