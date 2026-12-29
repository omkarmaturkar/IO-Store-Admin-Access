"""This laptop joins the server.

    the laptop package          install.ps1 puts the server's address in enroll.json in the agent's data folder
                                (SYSTEM and Administrators only). As soon as the agent reaches the server (a laptop
                                outside the office network: when it is on the VPN) it joins by its Windows device
                                proof: it signs the server's one-time challenge with the laptop's Windows device
                                certificate (Microsoft Entra ID), the server checks it with Microsoft, and the laptop
                                joins at once. A laptop that can't prove it waits in the panel until IT allows it
                                (Devices, Waiting to join); the agent asks again every few minutes. No code at all.
    while building (test copy)  python -m iostore_agent register --server ... with a laptop code (IOSTORE_CODE):
                                only the demo and test copies still take codes.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from . import VERSION
from .client import Client, ServerError, check_server_url
from .local import AgentFiles, server_addresses, trusted_root

log = logging.getLogger("iostore.register")

# after a try that did not work: wait this long before the next (network problems: shorter)
RETRY_NETWORK = [60, 120, 300, 600, 900]
RETRY_BUSY = 660
RETRY_REFUSED = 3600
RETRY_WAITING = 300          # waiting for IT to allow the laptop: asked again every 5 minutes
RETRY_IT_REFUSED = 6 * 3600  # IT refused it: asked again now and then (IT can still allow it)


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
    client = Client(server, ca_file=trusted_root(), addresses=server_addresses(files))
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


def join(files: AgentFiles, server: str) -> tuple[bool, str, str]:
    """Joins with the laptop's Windows device proof, or waits for IT. (ok, problem code, text): problem codes waiting,
    refused, network, tls, server_down, input, or another code the server gave."""
    from . import winsys
    try:
        server = check_server_url(server)
    except ValueError as exc:
        return False, "input", str(exc)
    key = files.key(create=True)
    public_key = AgentFiles.public_key_b64(key)
    with winsys.com():
        info = winsys.device_info()
        try:
            who = winsys.signed_in_user() or {}
        except Exception:  # noqa: BLE001 - who is signed in only helps IT decide
            who = {}
    client = Client(server, ca_file=trusted_root(), addresses=server_addresses(files))
    body = {"name": info["name"], "serial": info["serial"], "model": info["model"], "os_version": info["os_version"],
            "agent_version": VERSION, "public_key": public_key, "person": who.get("upn") or who.get("account") or ""}
    try:
        nonce = str(client.post("/api/agent/join/challenge", {}, signed=False).get("nonce") or "")
        proof, why = winsys.entra_proof(f"iostore-join|{nonce}|{public_key}".encode("utf-8")) if nonce else \
            (None, "the server gave no challenge")
        body.update({"nonce": nonce, "entra": proof} if proof else {"no_proof": why})
        result = client.post("/api/agent/join", body, signed=False)
    except ServerError as exc:
        if exc.code == "refused":
            files.write_join({"state": "refused", "text": exc.message})
            return False, "refused", exc.message
        return False, ("server_down" if exc.status >= 500 else exc.code or "server"), exc.message
    if not result.get("device_id"):
        files.write_join({"state": "waiting", "why": str(result.get("why") or "")[:200],
                          "text": str(result.get("error") or "")[:300]})
        return False, "waiting", f"{result.get('error') or 'waiting for IT'} ({result.get('why') or ''})"
    files.save_config({"server_url": server, "device_id": int(result["device_id"]), "name": result.get("name"),
                       "registered_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    files.write_join(None)
    text = f"{result.get('name')} joined {server} (number {result['device_id']})"
    try:
        files.backup_identity()
    except OSError as exc:
        text += f"; the copy of the identity could not be made: {exc}"
    return True, "", text


class Enroller:
    """For the service: joins the server install.ps1 named, when the server can be reached."""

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
        if pending.get("code"):              # a test copy on the PC where IO Store is built
            ok, problem, text = register(self.files, str(pending.get("server") or ""), str(pending.get("code") or ""))
        else:
            ok, problem, text = join(self.files, str(pending.get("server") or ""))
        if ok:
            self.files.clear_enroll()
            log.info("Registered: %s", text)
            return True
        self.fails += 1
        if problem in ("network", "tls", "server_down"):
            wait = RETRY_NETWORK[min(self.fails - 1, len(RETRY_NETWORK) - 1)]
        elif problem == "waiting":
            wait = RETRY_WAITING
        elif problem == "refused":
            wait = RETRY_IT_REFUSED
        elif problem == "rate_limited":
            wait = RETRY_BUSY                 # the server refuses this address for 10 minutes
        else:
            wait = RETRY_REFUSED
        self.next_try = time.monotonic() + wait
        (log.info if problem == "waiting" and self.fails > 1 else log.warning)(
            "Could not join yet (%s: %s); trying again in %d minutes", problem, text, max(1, wait // 60))
        return False
