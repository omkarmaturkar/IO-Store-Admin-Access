"""Talking to the server: plain HTTPS with JSON, every report signed with the laptop key.

rc.49: the server's last working address. The server's name is found through the company's DNS; on a VPN whose
DNS does not know it (or has a bad moment), the name lookup fails although the server can be reached. So the agent
remembers the address that last worked (ServerAddresses: a small file in its private folder, first filled from the
laptop package, which names the address the build PC found) and, only when the name lookup fails, connects to that
address. The connection is the same HTTPS: the certificate is still checked for the server's NAME, against the
package's own root certificate, so a wrong address can never pass for the server. When the name lookup works again,
the address it gives is what is remembered (a new address of the server is learned by itself).
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import logging
import os
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import VERSION

log = logging.getLogger("iostore.client")

SIG_PREFIX = "IOSTORE-AGENT-1"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _unreachable(exc, what: str) -> "ServerError":
    """A failure before any answer: "tls" when the server's certificate is not trusted, else "network"."""
    reason = getattr(exc, "reason", exc)
    if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError):
        return ServerError(0, "tls", f"The server's certificate is not trusted on this laptop: {reason}")
    return ServerError(0, "network", f"{what}: {reason}")


class ServerError(Exception):
    """status 0 means the server could not be reached (code "network", or "tls" for a certificate problem)."""

    def __init__(self, status: int, code: str, message: str, data: dict | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.data = data or {}


MAX_ADDRESSES = 4


def _ip(text) -> str:
    try:
        return str(ipaddress.ip_address(str(text).split("%")[0]))
    except ValueError:
        return ""


class ServerAddresses:
    """The server's addresses that last worked, for when its name cannot be looked up (rc.49).

    path: the file in the agent's private folder (server-address.json), or None (only in memory). seed: the
    addresses the laptop package names (found by the build PC), used until one worked here."""

    def __init__(self, path=None, seed=None):
        self.path = str(path) if path else None
        self._lock = threading.Lock()
        self._seed = [a for a in (_ip(x) for x in (seed or [])) if a][:MAX_ADDRESSES]
        self._known: dict[str, list[str]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("host"), str) and isinstance(data.get("addresses"), list):
                got = [a for a in (_ip(x) for x in data["addresses"]) if a][:MAX_ADDRESSES]
                if got:
                    self._known[data["host"].lower()] = got
        except (OSError, ValueError, UnicodeDecodeError):
            pass

    def get(self, host: str) -> list[str]:
        with self._lock:
            return list(self._known.get(host.lower()) or self._seed)

    def remember(self, host: str, address: str) -> None:
        """address answered with the server's real certificate: kept first (written only when it changes)."""
        address = _ip(address)
        if not address:
            return
        host = host.lower()
        with self._lock:
            old = self._known.get(host) or []
            if old[:1] == [address]:
                return
            new = ([address] + [a for a in old if a != address])[:MAX_ADDRESSES]
            self._known[host] = new
            if not self.path:
                return
            tmp = self.path + ".tmp"
            try:
                with open(tmp, "w", encoding="ascii") as f:
                    json.dump({"host": host, "addresses": new,
                               "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, f)
                os.replace(tmp, self.path)
            except OSError as exc:
                log.warning("The server's address could not be kept: %s", exc)


class _ServerConnection(http.client.HTTPSConnection):
    """HTTPS to the server; when its name cannot be looked up, to its last working address (the certificate is
    still checked for the name: server_hostname stays the name)."""

    def __init__(self, *args, addresses: ServerAddresses | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self._addresses = addresses
        self._fallback = ""
        plain = self._create_connection

        def create(address, *a, **kw):
            try:
                return plain(address, *a, **kw)
            except socket.gaierror as exc:          # the name lookup failed (not "no route", not "refused")
                if self._addresses is None or self._tunnel_host:
                    raise
                last: OSError = exc
                for ip in self._addresses.get(address[0]):
                    try:
                        sock = plain((ip, address[1]), *a, **kw)
                    except OSError as e:
                        last = e
                        continue
                    self._fallback = ip
                    return sock
                raise last
        self._create_connection = create

    def connect(self):
        super().connect()                           # TCP, then TLS: the certificate checked for the server's name
        if self._addresses is None or self._tunnel_host:
            return
        if self._fallback:
            log.info("The server's name could not be looked up; its last working address %s was used", self._fallback)
            return
        try:
            self._addresses.remember(self.host, self.sock.getpeername()[0])
        except OSError:
            pass


class _ServerHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, context, addresses: ServerAddresses | None):
        super().__init__(context=context)
        self._ctx = context
        self._addresses = addresses

    def https_open(self, req):
        return self.do_open(self._connection, req, context=self._ctx)

    def _connection(self, host, **kwargs):
        return _ServerConnection(host, addresses=self._addresses, **kwargs)


def signing_text(method: str, path: str, ts: str, nonce: str, body: bytes) -> bytes:
    return "\n".join([SIG_PREFIX, method.upper(), path, ts, nonce, hashlib.sha256(body).hexdigest()]).encode("utf-8")


def check_server_url(url: str) -> str:
    """HTTPS is required, except for a server on this same computer (used while building)."""
    url = (url or "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("The server address must look like https://server.example.com")
    if parts.scheme == "http" and parts.hostname not in LOCAL_HOSTS:
        raise ValueError("The server address must start with https:// (http is only allowed for this computer)")
    if parts.path not in ("", "/") or parts.query:
        raise ValueError("Give only the server address, without a path")
    return url


class Client:
    def __init__(self, server_url: str, device_id: int | None = None, key=None, timeout: int = 30,
                 ca_file: str | None = None, addresses: ServerAddresses | None = None):
        self.base = check_server_url(server_url)
        self.device_id = device_id
        self.key = key
        self.timeout = timeout
        self.clock_offset = 0          # seconds to add to this laptop's clock, learned from the server
        # ca_file (the laptop package's root certificate): only that certificate is trusted for the server, not
        # every certificate Windows trusts. Without it, the Windows certificate store is used.
        self.ca_file = ca_file
        self._ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        # straight to the server, never through a proxy set for a user (the server is on the company network);
        # addresses: its last working address when the name cannot be looked up (rc.49)
        self.addresses = addresses
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                   _ServerHTTPS(self._ctx, addresses))

    def post(self, path: str, data: dict, signed: bool = True, timeout: float | None = None) -> dict:
        try:
            return self._post(path, data, signed, timeout)
        except ServerError as exc:
            if exc.code == "clock" and signed and isinstance(exc.data.get("server_time_unix"), int):
                self.clock_offset = exc.data["server_time_unix"] - int(time.time())
                return self._post(path, data, signed, timeout)
            raise

    def ping(self, timeout: float = 8) -> dict:
        """GET /api/health (not signed): can the server be reached right now?"""
        req = urllib.request.Request(self.base + "/api/health", method="GET",
                                     headers={"Accept": "application/json", "User-Agent": f"IOStoreAgent/{VERSION}"})
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                text = resp.read()
        except urllib.error.HTTPError as exc:
            raise ServerError(exc.code, f"http_{exc.code}", f"The server answered {exc.code}") from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise _unreachable(exc, "The server could not be reached") from None
        try:
            out = json.loads(text or b"{}")
        except ValueError:
            raise ServerError(200, "bad_answer", "The server's answer is not JSON.") from None
        return out if isinstance(out, dict) else {}

    def _request(self, path: str, data: dict, signed: bool) -> urllib.request.Request:
        body = json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "User-Agent": f"IOStoreAgent/{VERSION}"}
        if signed:
            if not (self.device_id and self.key):
                raise ServerError(0, "not_registered", "This laptop is not registered yet.")
            ts = str(int(time.time()) + self.clock_offset)
            nonce = secrets.token_hex(16)
            sig = self.key.sign(signing_text("POST", path, ts, nonce, body))
            headers.update({"X-IO-Device": str(self.device_id), "X-IO-Time": ts, "X-IO-Nonce": nonce,
                            "X-IO-Signature": base64.b64encode(sig).decode("ascii")})
        return urllib.request.Request(self.base + path, data=body, method="POST", headers=headers)

    def download(self, path: str, data: dict, dest, sha256: str, max_bytes: int, timeout: int = 600,
                 on_progress=None) -> int:
        """A signed POST whose answer is a file. Written to dest; its SHA-256 must match. Returns the size.
        on_progress(done_bytes, total_bytes): after each part (the IO Store app's progress bar, rc.40). In the job
        thread, Cancel stops it after the part that is coming in (jobstop: at most a second or two)."""
        from . import jobstop
        req = self._request(path, data, True)
        h = hashlib.sha256()
        size = 0
        tmp = str(dest) + ".part"
        try:
            with self._opener.open(req, timeout=timeout) as resp, open(tmp, "wb") as f:
                total = int(resp.headers.get("Content-Length") or 0) if hasattr(resp, "headers") else 0
                while True:
                    jobstop.check()
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise ServerError(200, "bad_file", "The installer is larger than the store says.")
                    h.update(chunk)
                    f.write(chunk)
                    if on_progress is not None:
                        on_progress(size, total or max_bytes)
        except urllib.error.HTTPError as exc:
            _remove(tmp)
            raw = exc.read()
            try:
                info = json.loads(raw or b"{}")
            except ValueError:
                info = {}
            info = info if isinstance(info, dict) else {}
            raise ServerError(exc.code, str(info.get("code") or f"http_{exc.code}"),
                              str(info.get("error") or f"The server answered {exc.code}"), info)
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            _remove(tmp)
            raise _unreachable(exc, "The installer could not be downloaded") from None
        except (ServerError, jobstop.JobCancelled):
            _remove(tmp)
            raise
        if h.hexdigest() != sha256:
            os.remove(tmp)
            raise ServerError(200, "bad_file", "The downloaded installer is not the one IT uploaded (fingerprint differs).")
        os.replace(tmp, dest)
        return size

    def _post(self, path: str, data: dict, signed: bool, timeout: float | None = None) -> dict:
        req = self._request(path, data, signed)
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                text = resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                info = json.loads(raw or b"{}")
            except ValueError:
                info = {}
            if not isinstance(info, dict):
                info = {}
            raise ServerError(exc.code, str(info.get("code") or f"http_{exc.code}"),
                              str(info.get("error") or f"The server answered {exc.code}"), info)
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise _unreachable(exc, "The server could not be reached") from None
        try:
            out = json.loads(text or b"{}")
        except ValueError:
            raise ServerError(200, "bad_answer", "The server's answer is not JSON.")
        return out if isinstance(out, dict) else {}
