"""The app's logo from the Microsoft Store, before any laptop has the app.

An IO Store app shows its icon in the IO Store app and the panel before anyone installs it. The app's own icon from
the laptops (iconbank.py) needs a laptop that has it; for an app nobody has yet, its Microsoft Store listing has the
official logo in a good size (Claude, Zoom, Slack, Visual Studio Code, Notepad++, VLC, Spotify, WhatsApp...). The
server asks the Microsoft Store's public catalog, as the Microsoft Store app and winget do (no account, nothing is
sent but the app's name):

    GET https://storeedgefd.dsx.mp.microsoft.com/v9.0/search?market=US&locale=en-US&query=<name>&mediaType=apps
        -> Payload.SearchResults[]: ProductId, Title, PublisherName, Images[]: ImageType "logo", Url

A result is taken only when its title is the app's name (or the name and a subtitle: "Spotify - Music and Podcasts")
and its publisher is the app's publisher, so another app with a similar name never gives its logo. The picture is
checked like an icon IT uploads. An app that is not in the Microsoft Store keeps its other picture (its own icon
after the first install, or its website's picture).
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.parse
import urllib.request

from . import netsafe

SEARCH_URL = "https://storeedgefd.dsx.mp.microsoft.com/v9.0/search"
TIMEOUT = 8
JSON_MAX = 3 * 1024 * 1024
PICTURE_MAX = 450 * 1024            # what the panel and the icon check take
TRY_AGAIN_SECONDS = 24 * 3600       # an app the Microsoft Store has no logo for is asked again a day later
IMAGE_HOSTS = ("store-images.s-microsoft.com", "images-eds-ssl.xboxlive.com", "images-eds.xboxlive.com")
COMPANY_WORDS = {"inc", "llc", "ltd", "limited", "corp", "corporation", "co", "company", "gmbh", "pbc", "plc", "ag",
                 "sa", "srl", "bv", "pty", "the", "software", "technologies", "technology", "labs", "foundation"}
_lock = threading.Lock()
_tried: dict[str, tuple[float, dict | None]] = {}


def _norm(text) -> str:
    text = re.sub(r"[\u00ae\u2122\u00a9]", "", str(text or "").lower())
    return " ".join(re.sub(r"[^a-z0-9+#]+", " ", text).split())


def _company(text) -> set[str]:
    return {w for w in _norm(text).split() if w not in COMPANY_WORDS and len(w) > 1}


def same_publisher(a, b) -> bool:
    """"Anthropic, PBC" and "Anthropic PBC" are one publisher; "Microsoft Corporation" and "Microsoft" too."""
    wa, wb = _company(a), _company(b)
    return bool(wa and wb and (wa <= wb or wb <= wa or _norm(a).split()[0] == _norm(b).split()[0]))


def names_of(name: str, publisher: str = "") -> list[str]:
    """The app's name as the Microsoft Store may list it: as it is, and without the company in front."""
    out = [_norm(name)]
    first = (_norm(publisher).split() or [""])[0]
    if first and out[0].startswith(first + " "):
        out.append(out[0][len(first) + 1:])
    return [n for n in out if n]


def same_title(title, names: list[str]) -> bool:
    """The title is the app's name, or the name and a subtitle after a dash or colon ("Spotify - Music and
    Podcasts")."""
    t = _norm(title)
    head = _norm(re.split(r"\s+[-\u2013\u2014|]\s+|:\s", str(title or ""), maxsplit=1)[0])
    return any(n and (t == n or head == n) for n in names)


def _results(payload) -> list[dict]:
    """Payload.SearchResults, or any list of results with a ProductId and a Title found in the answer."""
    if isinstance(payload, dict):
        p = payload.get("Payload") if isinstance(payload.get("Payload"), dict) else payload
        rows = p.get("SearchResults") if isinstance(p, dict) else None
        if isinstance(rows, list):
            return [r for r in rows if isinstance(r, dict)]
    found: list[dict] = []

    def walk(x, depth=0):
        if depth > 6 or len(found) > 60:
            return
        if isinstance(x, dict):
            if x.get("ProductId") and x.get("Title"):
                found.append(x)
            for v in x.values():
                walk(v, depth + 1)
        elif isinstance(x, list):
            for v in x:
                walk(v, depth + 1)
    walk(payload)
    return found


def logo_url(result: dict) -> str:
    """The result's logo picture (ImageType logo; else a tile or box art), on Microsoft's picture servers only."""
    imgs = [i for i in (result.get("Images") or []) if isinstance(i, dict)]
    for kind in ("logo", "tile", "boxart", "icon"):
        for i in imgs:
            url = str(i.get("Url") or i.get("Uri") or "")
            if url.startswith("//"):
                url = "https:" + url
            if str(i.get("ImageType") or i.get("ImagePurpose") or "").lower() == kind and \
                    urllib.parse.urlsplit(url).scheme == "https" and urllib.parse.urlsplit(url).hostname in IMAGE_HOSTS:
                return url
    return ""


def _sized(url: str) -> list[str]:
    """The picture at 256 x 256 when Microsoft's picture server can make it so, then as it is."""
    out = []
    host = urllib.parse.urlsplit(url).hostname or ""
    if host.startswith("images-eds"):
        out.append(re.sub(r"([?&])format=source", r"\1format=png", url) + "&w=256&h=256")
    elif host == "store-images.s-microsoft.com" and "?" not in url:
        out.append(url + "?w=256&h=256")
    out.append(url)
    return out


def _get(url: str, limit: int, accept: str) -> tuple[bytes, str]:
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "IOStore/5 (+logo for an IT app catalog)"})
    with netsafe.urlopen(req, timeout=TIMEOUT, hosts=IMAGE_HOSTS + (urllib.parse.urlsplit(SEARCH_URL).hostname,)) as r:
        data = r.read(limit + 1)
        return data, str(r.headers.get("Content-Type") or "")


def _picture(data: bytes) -> str:
    from .store import LOGO_MIMES, _logo_ok
    for mime in ("image/png", "image/jpeg", "image/webp"):
        if any(data.startswith(m) for m in LOGO_MIMES.get(mime, ())) and _logo_ok(mime, data):
            return mime
    return ""


def find(name: str, publisher: str = "", fetch=None) -> dict:
    """The Microsoft Store's logo of this app: {"mime", "data", "from", "title", "product_id"}, or {"none": why}.
    fetch(url, limit, accept) -> (bytes, content type) is the self-test's pretend internet."""
    fetch = fetch or _get
    names = names_of(name, publisher)
    if not names:
        return {"none": "no name"}
    try:
        raw, _ct = fetch(SEARCH_URL + "?" + urllib.parse.urlencode(
            {"market": "US", "locale": "en-US", "query": str(name)[:100], "mediaType": "apps",
             "deviceFamily": "Windows.Desktop"}), JSON_MAX, "application/json")
        payload = json.loads(raw[:JSON_MAX].decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - no answer: the app keeps its other picture
        return {"none": f"the Microsoft Store did not answer ({type(exc).__name__})"}
    hits = [r for r in _results(payload) if same_title(r.get("Title"), names)]
    if publisher:
        hits = [r for r in hits if same_publisher(r.get("PublisherName") or r.get("Publisher"), publisher)]
    else:                                     # no publisher to compare: only the exact name, and only one such app
        hits = [r for r in hits if _norm(r.get("Title")) in names]
        hits = hits if len(hits) == 1 else []
    if not hits:
        return {"none": "not in the Microsoft Store under this name and publisher"}
    hit = hits[0]
    url = logo_url(hit)
    if not url:
        return {"none": "its Microsoft Store listing has no logo"}
    for u in _sized(url):
        try:
            data, _ct = fetch(u, PICTURE_MAX, "image/png,image/*")
        except Exception:  # noqa: BLE001 - the next size is tried
            continue
        if not data or len(data) > PICTURE_MAX:
            continue
        mime = _picture(data)
        if not mime:
            continue
        try:
            from .store import check_icon
            check_icon(data)
        except Exception:  # noqa: BLE001 - not square, too small: the next size is tried
            continue
        return {"mime": mime, "data": data, "from": "the Microsoft Store (" + str(hit.get("Title") or name)[:80] + ")",
                "title": str(hit.get("Title") or "")[:120], "product_id": str(hit.get("ProductId") or "")[:20]}
    return {"none": "its Microsoft Store logo could not be downloaded"}


def find_cached(name: str, publisher: str = "", fetch=None) -> dict:
    """find(), asked at most once a day for the same name and publisher (also when the Store has nothing)."""
    key = _norm(name) + "|" + _norm(publisher)
    now = time.monotonic()
    with _lock:
        got = _tried.get(key)
        if got and now - got[0] < TRY_AGAIN_SECONDS:
            return got[1] or {"none": "asked a short while ago"}
    res = find(name, publisher, fetch)
    with _lock:
        if len(_tried) > 2000:
            _tried.clear()
        # no answer (no internet for a moment): asked again in 15 minutes, not a day later
        when = now - TRY_AGAIN_SECONDS + 900 if "did not answer" in str(res.get("none") or "") else now
        _tried[key] = (when, res)
    return res


def forget() -> None:
    with _lock:
        _tried.clear()
