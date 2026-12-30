"""Tells the IO Store server that IO Store is being removed from this laptop (rc.50).

This file stands alone on purpose: only the Python standard library and cryptography, no other IO Store module.
Remove-IOStore.ps1 carries a copy of it and runs it with the laptop's own IO Store Python, whatever IO Store
version is installed there (rc.31 and newer). The agent's "goodbye" command (used by uninstall.ps1) runs the same
code.

    python -I -B goodbye.py --how script|uninstall|uninstall_data [--data DIR] [--package DIR] [--fallback IP]...

It reads the laptop's registration (agent.json: the server's address and the laptop's number) and its key
(device-key.pem) in the agent's folder, signs POST /api/agent/goodbye with that key (the same signature as every
report of the agent) and prints one line of JSON: {"result": ..., "message": ...}. Nothing on the laptop changes.

    told            the server has it: the panel shows the laptop as without IO Store at once
    already         the server had already removed this laptop, or does not know it
    not_registered  the laptop has no registration: there is nothing to tell
    old_server      the server is older than rc.50 (it has no goodbye)
    unreachable     the server could not be reached (the laptop is not on the office network or the VPN)
    refused         the server refused it (the message says why)
    failed          something else went wrong (the message says what)

Exit code: 0 told, already or not_registered; 3 unreachable; 4 old_server; 1 refused or failed.

When the server's name cannot be looked up (a VPN without the company's DNS), its addresses are tried: the last
working one the agent kept (server-address.json, rc.49), the ones the laptop package names (package.json), and
--fallback. The certificate is still checked for the server's name, against the laptop package's own root
certificate when the package has one.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import socket
import ssl
import sys
import time
import urllib.parse
from pathlib import Path

SIG_PREFIX = "IOSTORE-AGENT-1"
PATH = "/api/agent/goodbye"
HOWS = ("script", "uninstall", "uninstall_data")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
TRIES = 3
TIMEOUT_SECONDS = 15
PAUSE_SECONDS = 5
EXIT = {"told": 0, "already": 0, "not_registered": 0, "unreachable": 3, "old_server": 4, "refused": 1, "failed": 1}


def default_data() -> Path:
    return Path(os.environ.get("ProgramData") or r"C:\ProgramData") / "IOStore" / "Agent"


def default_package() -> Path:
    return Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files") / "IO Store"


def _json(path: Path) -> dict:
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, UnicodeDecodeError):
        return {}


def _ip(text) -> str:
    try:
        return str(ipaddress.ip_address(str(text).strip().split("%")[0]))
    except ValueError:
        return ""


def identity(data_dir: Path):
    """(server address, laptop number, key) from agent.json and device-key.pem, else from their checked copy in
    backup\\ (both from the same folder), else None."""
    from cryptography.hazmat.primitives import serialization
    for folder in (data_dir, data_dir / "backup"):
        cfg = _json(folder / "agent.json")
        url = str(cfg.get("server_url") or "").strip().rstrip("/")
        try:
            device_id = int(cfg.get("device_id"))
        except (TypeError, ValueError):
            continue
        if not url or device_id <= 0:
            continue
        try:
            key = serialization.load_pem_private_key((folder / "device-key.pem").read_bytes(), password=None)
        except (OSError, ValueError, TypeError):
            continue
        if not hasattr(key, "sign"):
            continue
        return url, device_id, key
    return None


def addresses(data_dir: Path, package_dir: Path, host: str, extra=None) -> list[str]:
    """The server's addresses to try when its name cannot be looked up (in this order, each once)."""
    found: list[str] = []
    kept = _json(data_dir / "server-address.json")
    if str(kept.get("host") or "").lower() == host.lower() and isinstance(kept.get("addresses"), list):
        found += [_ip(a) for a in kept["addresses"]]
    package = _json(package_dir / "package.json")
    if isinstance(package.get("server_addresses"), list):
        found += [_ip(a) for a in package["server_addresses"]]
    found += [_ip(a) for a in (extra or [])]
    out: list[str] = []
    for a in found:
        if a and a not in out:
            out.append(a)
    return out[:6]


def context(package_dir: Path) -> ssl.SSLContext:
    """Only the laptop package's own root certificate when it has one (as the agent trusts the server); else the
    certificates Windows trusts."""
    rel = _json(package_dir / "package.json").get("root_ca")
    if rel:
        ca = package_dir / str(rel)
        if ca.is_file():
            return ssl.create_default_context(cafile=str(ca))
    return ssl.create_default_context()


class _Connection(http.client.HTTPSConnection):
    """HTTPS straight to the server (never through a proxy); when its name cannot be looked up, to its addresses.
    The certificate is checked for the name either way."""

    def __init__(self, host: str, port: int, ctx: ssl.SSLContext, fallback: list[str], timeout: float):
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ctx = ctx
        self._fallback = fallback
        self.used = ""

    def connect(self):
        try:
            sock = socket.create_connection((self.host, self.port), self.timeout)
        except socket.gaierror as exc:
            last: OSError = exc
            sock = None
            for ip in self._fallback:
                try:
                    sock = socket.create_connection((ip, self.port), self.timeout)
                except OSError as e:
                    last = e
                    continue
                self.used = ip
                break
            if sock is None:
                raise last
        try:
            self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def _signed_post(url: str, device_id: int, key, body: dict, ctx: ssl.SSLContext, fallback: list[str],
                 offset: int = 0) -> tuple[int, dict, str]:
    parts = urllib.parse.urlsplit(url)
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ts = str(int(time.time()) + offset)
    nonce = secrets.token_hex(16)
    text = "\n".join([SIG_PREFIX, "POST", PATH, ts, nonce, hashlib.sha256(raw).hexdigest()]).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "IOStoreGoodbye/1",
               "X-IO-Device": str(device_id), "X-IO-Time": ts, "X-IO-Nonce": nonce,
               "X-IO-Signature": base64.b64encode(key.sign(text)).decode("ascii")}
    if parts.scheme == "https":
        conn = _Connection(parts.hostname, parts.port or 443, ctx, fallback, TIMEOUT_SECONDS)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=TIMEOUT_SECONDS)
    try:
        conn.request("POST", PATH, body=raw, headers=headers)
        resp = conn.getresponse()
        status, data = resp.status, resp.read(65536)
        used = getattr(conn, "used", "")
    finally:
        conn.close()
    try:
        answer = json.loads(data or b"{}")
    except ValueError:
        answer = {}
    return status, (answer if isinstance(answer, dict) else {}), used


def run(how: str, data_dir: Path | None = None, package_dir: Path | None = None, fallback=None,
        version: str = "", tries: int = TRIES, pause: float = PAUSE_SECONDS) -> dict:
    """Tells the server; returns {"result", "message", ...} (see the top of this file)."""
    data_dir = Path(data_dir) if data_dir else default_data()
    package_dir = Path(package_dir) if package_dir else default_package()
    if how not in HOWS:
        return {"result": "failed", "message": f"how must be one of {', '.join(HOWS)}"}
    try:
        ident = identity(data_dir)
    except Exception as exc:  # noqa: BLE001 - a damaged key file or a missing library: say what it was
        return {"result": "failed", "message": f"The laptop's registration could not be read: {exc}"[:300]}
    if not ident:
        return {"result": "not_registered", "message": "This laptop has no IO Store registration: nothing to tell "
                                                       "the server"}
    url, device_id, key = ident
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname or parts.scheme not in ("https", "http") or \
            (parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS):
        return {"result": "failed", "message": f"The server address in agent.json is not usable: {url}"[:300]}
    if not version:
        version = str(_json(package_dir / "package.json").get("version") or "")
    body = {"how": how, "agent_version": version[:40]}
    out = {"server": url, "device_id": device_id}
    try:
        ctx = context(package_dir)
    except (OSError, ssl.SSLError, ValueError) as exc:
        return dict(out, result="failed", message=f"The root certificate could not be read: {exc}"[:300])
    fallback_ips = addresses(data_dir, package_dir, parts.hostname, fallback)
    offset, last = 0, ""
    for attempt in range(max(1, tries)):
        if attempt and pause:
            time.sleep(pause)
        try:
            status, answer, used = _signed_post(url, device_id, key, body, ctx, fallback_ips, offset)
        except ssl.SSLCertVerificationError as exc:
            last = f"the server's certificate was not accepted ({getattr(exc, 'verify_message', '') or exc})"
            continue
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            continue
        code = str(answer.get("code") or "")
        if status == 200 and answer.get("ok"):
            via = f" (by its address {used})" if used else ""
            return dict(out, result="told", message=f"The IO Store server has it{via}: laptop {device_id} shows as "
                                                    "without IO Store")
        if code == "clock" and isinstance(answer.get("server_time_unix"), int) and offset == 0:
            offset = answer["server_time_unix"] - int(time.time())
            continue
        if code in ("removed", "unknown_device"):
            return dict(out, result="already", message="The IO Store server had already removed this laptop")
        if status in (404, 405):
            return dict(out, result="old_server", message="The IO Store server is older than rc.50: it has no "
                                                          "goodbye, so the panel was not told")
        if status in (429, 500, 502, 503, 504):
            last = f"the server answered {status}"
            continue
        reason = str(answer.get("error") or code or "no reason given")
        return dict(out, result="refused", message=f"The IO Store server answered {status}: {reason}"[:300])
    return dict(out, result="unreachable", message=f"The IO Store server could not be reached at {url}: {last}"[:300])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="goodbye", description="Tell the IO Store server that IO Store is being "
                                                                 "removed from this laptop")
    parser.add_argument("--how", required=True, choices=HOWS)
    parser.add_argument("--data", default=None, help="the agent's folder (C:\\ProgramData\\IOStore\\Agent)")
    parser.add_argument("--package", default=None, help="the IO Store program folder (C:\\Program Files\\IO Store)")
    parser.add_argument("--fallback", action="append", default=[], help="a server address to try when the name "
                                                                        "cannot be looked up")
    parser.add_argument("--version", default="", help="the IO Store version on this laptop")
    args = parser.parse_args(argv)
    try:
        result = run(args.how, args.data, args.package, args.fallback, args.version)
    except Exception as exc:  # noqa: BLE001 - one JSON line, whatever happened
        result = {"result": "failed", "message": f"{type(exc).__name__}: {exc}"[:300]}
    print(line(result))
    return EXIT.get(result.get("result"), 1)


def line(result: dict) -> str:
    """The one line the scripts read: "result" and "message" first."""
    first = {"result": result.get("result", "failed"), "message": result.get("message", "")}
    first.update({k: v for k, v in result.items() if k not in first})
    return json.dumps(first, ensure_ascii=True)


if __name__ == "__main__":
    sys.exit(main())
