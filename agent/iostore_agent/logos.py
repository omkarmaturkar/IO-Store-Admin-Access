"""The logo of an app, for IT's IO Store form: when IT presses Check, the form fills in by itself, logo included.

The agent tries, in this order:

    1. the app's own icon, when the app is installed on the laptop that checks (the same icon Windows shows in
       Settings > Apps; work.py reads it with the IO Store app's icon reader)
    2. the picture the app's website gives for itself: winget's Homepage, then the Publisher Url. The page's
       <link rel="icon" ...> and <link rel="apple-touch-icon" ...> pictures, the biggest first, then
       /favicon.ico. A picture smaller than 48 x 48 pixels is not taken (it would look blurred as an icon).
       Code-hosting sites (GitHub, GitLab, SourceForge ...) are skipped: their picture is their own logo.

Plain Python (no Windows calls), so the self-tests run it against a small web server of their own. Only http and
https pages on the internet are read (never this network: no private, loopback or link-local address), at most
LOGO_MAX_BYTES a picture and PAGE_MAX_BYTES a page, with a short time limit, and only pictures are kept (their
first bytes are checked). The server checks the picture again, and the panel fits it into a square PNG.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request

LOGO_MAX_BYTES = 400 * 1024
PAGE_MAX_BYTES = 768 * 1024
TIMEOUT = 8
MIN_SIDE = 48
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) IOStoreAgent/5.0 (app logo for IT's catalog)"
CODE_HOSTS = ("github.com", "gitlab.com", "sourceforge.net", "bitbucket.org", "codeberg.org", "github.io",
              "launchpad.net", "apps.microsoft.com")
_LINK = re.compile(r"<link\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(r"""([a-zA-Z:-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""")


def kind_of(data: bytes) -> str:
    """The picture's type from its first bytes ('' when it is not a picture the IO Store takes)."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"\x00\x00\x01\x00":
        return "image/x-icon"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    head = data[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if (head.startswith(b"<svg") or head.startswith(b"<?xml")) and b"<svg" in head:
        return "image/svg+xml"
    return ""


def side_of(data: bytes, mime: str) -> int:
    """The longer side of the picture in pixels (the biggest size of an .ico); 512 for SVG (it scales); 0 when not
    known."""
    try:
        if mime == "image/png" and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return max(w, h)
        if mime == "image/gif":
            w, h = struct.unpack("<HH", data[6:10])
            return max(w, h)
        if mime == "image/x-icon":
            n = struct.unpack("<H", data[4:6])[0]
            best = 0
            for i in range(min(n, 40)):
                e = data[6 + 16 * i: 22 + 16 * i]
                if len(e) < 16:
                    break
                best = max(best, e[0] or 256, e[1] or 256)
            return best
        if mime == "image/jpeg":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    i += 1
                    continue
                marker = data[i + 1]
                if marker in (0xC0, 0xC1, 0xC2, 0xC3):
                    h, w = struct.unpack(">HH", data[i + 5:i + 9])
                    return max(w, h)
                i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
            return 0
        if mime == "image/webp":
            if data[12:16] == b"VP8X":
                w = 1 + int.from_bytes(data[24:27], "little")
                h = 1 + int.from_bytes(data[27:30], "little")
                return max(w, h)
            if data[12:16] == b"VP8 ":
                w, h = struct.unpack("<HH", data[26:30])
                return max(w & 0x3FFF, h & 0x3FFF)
            if data[12:16] == b"VP8L":
                b = int.from_bytes(data[21:25], "little")
                return max((b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1)
        if mime == "image/svg+xml":
            return 512
    except (struct.error, IndexError):
        return 0
    return 0


def public_url(url: str, resolve=socket.getaddrinfo) -> bool:
    """An http(s) address on the internet: not this laptop and not a private network."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or not u.hostname:
        return False
    try:
        infos = resolve(u.hostname, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return bool(infos)


class _NoPrivateRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not public_url(newurl):
            raise urllib.error.HTTPError(newurl, code, "redirect to an address that is not on the internet",
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, limit: int) -> tuple[bytes, str, str] | None:
    """(body, final address, content type) of an internet address, at most limit bytes; None when it fails."""
    if not public_url(url):
        return None
    opener = urllib.request.build_opener(_NoPrivateRedirects())
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,image/*,*/*;q=0.5"})
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            body = r.read(limit + 1)
            if len(body) > limit:
                return None
            return body, r.geturl(), str(r.headers.get("Content-Type") or "")
    except (urllib.error.URLError, OSError, ValueError, UnicodeError):
        return None


def _attrs(tag: str) -> dict:
    out = {}
    for k, v in _ATTR.findall(tag):
        out[k.lower()] = v.strip("\"'").strip()
    return out


def icon_links(html: str, base: str) -> list[tuple[int, str]]:
    """The pictures a page names for itself, best first: [(score, absolute address)]. A size the page gives
    counts (sizes="192x192"); an apple-touch-icon is 180 when not given; an SVG scales (512); a plain icon 32."""
    out = []
    for tag in _LINK.findall(html or ""):
        a = _attrs(tag)
        rel = a.get("rel", "").lower().split()
        href = a.get("href", "")
        if not href or not ({"icon", "apple-touch-icon", "apple-touch-icon-precomposed"} & set(rel)):
            continue
        if "mask-icon" in rel:
            continue
        sizes = re.findall(r"(\d{1,4})x(\d{1,4})", a.get("sizes", ""))
        typ = a.get("type", "").lower()
        if sizes:
            score = max(max(int(w), int(h)) for w, h in sizes)
        elif a.get("sizes", "").lower() == "any" or typ == "image/svg+xml" or href.lower().split("?")[0].endswith(".svg"):
            score = 512
        elif "apple-touch-icon" in rel or "apple-touch-icon-precomposed" in rel:
            score = 180
        else:
            score = 32
        if href.startswith("data:"):
            out.append((score, href))
        else:
            out.append((score, urllib.parse.urljoin(base, href)))
    out.sort(key=lambda x: -min(x[0], 512))
    return out


def _data_url(href: str) -> bytes | None:
    m = re.match(r"^data:image/[a-z0-9.+-]+;base64,([A-Za-z0-9+/=\s]+)$", href, re.IGNORECASE)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1))
    except ValueError:
        return None


def _host_skipped(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in CODE_HOSTS)


def from_website(urls: list[str], get=fetch) -> dict | None:
    """The app's logo from its website(s): {"mime", "data", "from", "side"}, or None. get(url, limit) as fetch."""
    tried: set[str] = set()
    best = None
    for site in urls:
        if not isinstance(site, str) or not site.lower().startswith(("http://", "https://")) or _host_skipped(site):
            continue
        host = urllib.parse.urlsplit(site).hostname or ""
        if host in tried:
            continue
        tried.add(host)
        page = get(site, PAGE_MAX_BYTES)
        cands: list[tuple[int, str]] = []
        if page:
            body, final, ctype = page
            if "html" in ctype.lower() or b"<html" in body[:4096].lower() or b"<link" in body.lower():
                cands = icon_links(body.decode("utf-8", "replace"), final)
            site = final or site
        root = urllib.parse.urljoin(site, "/favicon.ico")
        cands.append((16, root))
        seen: set[str] = set()
        for score, url in cands:
            if url in seen:
                continue
            seen.add(url)
            if url.startswith("data:"):
                data = _data_url(url)
                where = f"the website {host}"
            else:
                got = get(url, LOGO_MAX_BYTES)
                data = got[0] if got else None
                where = url
            if not data:
                continue
            mime = kind_of(data)
            side = side_of(data, mime) if mime else 0
            if not mime or (side and side < MIN_SIDE):
                continue
            pick = {"mime": mime, "data": data, "from": where[:200], "side": side or score}
            if best is None or pick["side"] > best["side"]:
                best = pick
            if pick["side"] >= 128:
                return pick
        if best:
            return best
    return best


def as_answer(logo: dict | None) -> dict | None:
    """The logo as the agent sends it with its answer to Check: {"mime", "b64", "from"}."""
    if not logo or not logo.get("data") or len(logo["data"]) > LOGO_MAX_BYTES:
        return None
    return {"mime": logo["mime"], "b64": base64.b64encode(logo["data"]).decode("ascii"),
            "from": str(logo.get("from") or "")[:200]}
