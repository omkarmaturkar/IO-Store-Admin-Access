"""Registering this laptop with the server, with a laptop code from IT.

Two ways:
    by hand / while building    python -m iostore_agent register --server ... (the code from IOSTORE_CODE or typed)
    the laptop package          install.ps1 puts the code in enroll.json in the agent's data folder (SYSTEM and
                                Administrators only). The agent registers as soon as it reaches the server (a laptop
                                outside the office network registers when it is on the VPN) and then deletes the file.
                                The code is never kept anywhere else and never logged.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from . import VERSION
from .client import Client, ServerError, check_server_url
from .local import AgentFiles, trusted_root

log = logging.getLogger("iostore.register")

# after a try that did not work: wait this long before the next (network problems: shorter)
RETRY_NETWORK = [60, 120, 300, 600, 900]
RETRY_BUSY = 660
RETRY_REFUSED = 3600


def register(files: AgentFiles, server: str, code: str) -> tuple[bool, str, str]:
    """(ok, problem code, text). problem codes: bad_code, already_active, rate_limited, network, tls, server_down,
    input, or another code the server gave."""
    from . import winsys
    try:
        server = check_server_url(server)
    except ValueError as exc:
        return False, "input", str(exc)
    code = (code or "").strip()
    if not code:
        return False, "input", "no laptop code given"
    key = files.key(create=True)
    with winsys.com():
        info = winsys.device_info()
    client = Client(server, ca_file=trusted_root())
    try:
        result = client.post("/api/agent/register", {
            "code": code, "name": info["name"], "serial": info["serial"], "model": info["model"],
            "os_version": info["os_version"], "agent_version": VERSION,
            "public_key": AgentFiles.public_key_b64(key)}, signed=False)
    except ServerError as exc:
        # a server that answers 5xx is down for a moment (restarting, behind nginx): like no connection
        return False, ("server_down" if exc.status >= 500 else exc.code or "server"), exc.message
    files.save_config({"server_url": server, "device_id": int(result["device_id"]), "name": result.get("name"),
                       "registered_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    text = f"{result.get('name')} registered with {server} (number {result['device_id']})"
    try:
        files.backup_identity()          # the checked copy that self-repair puts back if a file is damaged
    except OSError as exc:
        text += f"; the copy of the identity could not be made: {exc}"
    return True, "", text


class Enroller:
    """For the service: registers with the code install.ps1 left, when the server can be reached."""

    def __init__(self, files: AgentFiles):
        self.files = files
        self.next_try = 0.0
        self.fails = 0

    def wake(self) -> None:
        """The network changed: try again at once."""
        self.next_try = 0.0

    def step(self) -> bool:
        """Called while the laptop is not registered. True when it is registered now."""
        pending = self.files.read_enroll()
        if not pending or time.monotonic() < self.next_try:
            return False
        ok, problem, text = register(self.files, str(pending.get("server") or ""), str(pending.get("code") or ""))
        if ok:
            self.files.clear_enroll()
            log.info("Registered: %s", text)
            return True
        self.fails += 1
        if problem in ("network", "tls", "server_down"):
            wait = RETRY_NETWORK[min(self.fails - 1, len(RETRY_NETWORK) - 1)]
        elif problem == "rate_limited":
            wait = RETRY_BUSY                 # the server refuses this address for 10 minutes
        else:
            wait = RETRY_REFUSED
        self.next_try = time.monotonic() + wait
        log.warning("Could not register yet (%s: %s); trying again in %d minutes", problem, text, max(1, wait // 60))
        return False
