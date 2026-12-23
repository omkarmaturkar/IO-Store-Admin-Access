"""Talking to the server: plain HTTPS with JSON, every report signed with the laptop key."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import VERSION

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
                 ca_file: str | None = None):
        self.base = check_server_url(server_url)
        self.device_id = device_id
        self.key = key
        self.timeout = timeout
        self.clock_offset = 0          # seconds to add to this laptop's clock, learned from the server
        # ca_file (the laptop package's root certificate): only that certificate is trusted for the server, not
        # every certificate Windows trusts. Without it, the Windows certificate store is used.
        self.ca_file = ca_file
        self._ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        # straight to the server, never through a proxy set for a user (the server is on the company network)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                   urllib.request.HTTPSHandler(context=self._ctx))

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
