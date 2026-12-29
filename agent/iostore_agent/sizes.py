"""Download sizes of winget apps (rc.47), measured on the laptop for the IO Store app's details page.

winget's catalog has no size, only the installer's link. When the server asks (the heartbeat answer's "measure",
at most a few winget IDs), the agent reads each installer's link from winget show (winact.installer_info) and asks
the installer's own web server for the file's size: a HEAD request, or when the server does not answer HEAD, a GET
of its first byte (Range: bytes=0-0), whose answer names the whole size. Nothing is downloaded. The sizes go back
to /api/agent/sizes; the server keeps them (appsizes.py) and sends them with the store list.

Safe on the office network: only https links on the internet are asked (never a private, loopback or link-local
address, also not after a redirect or behind a name that points inside), at most 5 redirects, 15 seconds each.
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import re
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request

log = logging.getLogger("iostore.agent.sizes")

TIMEOUT = 15
MAX_IDS = 10
MAX_SIZE = 64 * 1024 ** 3
_RANGE_RE = re.compile(r"bytes\s+\d+-\d+/(\d+)", re.I)


class Refused(urllib.error.URLError):
    pass


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def check_url(url: str, local_ok: bool = False) -> None:
    p = urllib.parse.urlsplit(str(url or ""))
    host = (p.hostname or "").lower()
    if local_ok and p.scheme in ("http", "https") and host == "127.0.0.1":
        return
    if p.scheme != "https" or not host:
        raise Refused("only https links are measured")
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None and not _public(str(literal)):
        raise Refused(f"{host} is not an internet address")


class _Conn(http.client.HTTPSConnection):
    """The address reached is checked before anything is sent (through a proxy: the proxy decides)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        plain = self._create_connection

        def create(address, *a, **kw):
            sock = plain(address, *a, **kw)
            if not self._tunnel_host:
                peer = sock.getpeername()[0]
                if not _public(peer):
                    sock.close()
                    raise Refused(f"{address[0]} is at {peer}, not an internet address")
            return sock
        self._create_connection = create


class _Https(urllib.request.HTTPSHandler):
    def __init__(self):
        self._ctx = ssl.create_default_context()
        super().__init__(context=self._ctx)

    def https_open(self, req):
        return self.do_open(_Conn, req, context=self._ctx)


class _Redirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, local_ok: bool):
        super().__init__()
        self.local_ok = local_ok

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, self.local_ok)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(req, local_ok: bool):
    handlers = [_Redirect(local_ok)]
    if not local_ok:
        handlers.append(_Https())
    return urllib.request.build_opener(*handlers).open(req, timeout=TIMEOUT)


def _size_from(headers, status: int) -> int | None:
    rng = _RANGE_RE.search(str(headers.get("Content-Range") or ""))
    if rng:
        return int(rng.group(1))
    if status == 200:
        n = str(headers.get("Content-Length") or "").strip()
        if n.isdigit():
            return int(n)
    return None


def remote_size(url: str, local_ok: bool = False) -> tuple[int | None, str]:
    """(size in bytes, why not) of the file at an https link, without downloading it."""
    try:
        check_url(url, local_ok)
    except Refused as exc:
        return None, str(exc.reason)
    agent = {"User-Agent": "IOStore/5 (download size)", "Accept": "*/*", "Accept-Encoding": "identity"}
    why = ""
    try:
        with _open(urllib.request.Request(url, method="HEAD", headers=agent), local_ok) as r:
            n = _size_from(r.headers, r.status)
            if n:
                return (n if n <= MAX_SIZE else None), ("" if n <= MAX_SIZE else "the size given is too large")
    except Refused as exc:
        return None, str(exc.reason)
    except urllib.error.HTTPError as exc:
        why = f"the web server answered {exc.code}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        why = f"the web server could not be reached ({exc})"[:200]
    # no size from HEAD (or HEAD refused): the first byte only; its answer names the whole size
    try:
        with _open(urllib.request.Request(url, headers={**agent, "Range": "bytes=0-0"}), local_ok) as r:
            n = _size_from(r.headers, r.status)          # the body is never read: closing ends the transfer
            if n:
                return (n if n <= MAX_SIZE else None), ("" if n <= MAX_SIZE else "the size given is too large")
            return None, why or "the web server does not tell the size"
    except Refused as exc:
        return None, str(exc.reason)
    except urllib.error.HTTPError as exc:
        return None, f"the web server answered {exc.code}"
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return None, f"the web server could not be reached ({exc})"[:200]


def measure(ids: list, actions) -> list[dict]:
    """[{winget_id, size, version, why}] for each winget ID (actions: winact, or the tests' stand-in)."""
    out = []
    for wid in [str(x) for x in ids if isinstance(x, str) and x.strip()][:MAX_IDS]:
        item = {"winget_id": wid[:200], "size": None, "version": "", "why": ""}
        try:
            info = actions.installer_info(wid)
        except Exception as exc:  # noqa: BLE001 - one app's problem never stops the others
            info = {"found": False, "why": f"winget show failed ({exc})"[:200]}
        if info.get("found") and info.get("installer_url"):
            item["version"] = str(info.get("version") or "")[:64]
            item["size"], item["why"] = remote_size(str(info["installer_url"]))
        else:
            item["why"] = str(info.get("why") or "not found by winget")[:200]
        out.append(item)
        log.info("Download size of %s: %s%s", wid, item["size"] if item["size"] else "unknown",
                 f" ({item['why']})" if item["why"] else "")
    return out


class Measurer:
    """One measuring run at a time, in its own thread (winget show takes a few seconds per app)."""

    def __init__(self):
        self._busy = threading.Lock()

    def start(self, ids: list, actions, send) -> bool:
        if not ids or not self._busy.acquire(blocking=False):
            return False

        def run():
            try:
                results = measure(ids, actions)
                if results:
                    send({"sizes": results})
            except Exception:  # noqa: BLE001
                log.exception("Download sizes could not be measured")
            finally:
                self._busy.release()

        threading.Thread(target=run, name="download-sizes", daemon=True).start()
        return True
