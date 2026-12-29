"""Why the IO Store server cannot be reached.

The server is on the company's private network, so a laptop outside the office reaches it only through the
VPN. After a failed request the agent looks once (at most every 20 seconds) at what is missing:

    ok        the server answered
    office    this laptop has a network, but the server's name or address cannot be reached: it is not on the
              office network. The IO Store app asks the person to connect to the VPN.
    offline   this laptop has no network connection at all (Wi-Fi off, no cable)
    down      the server's address answers, but the IO Store server does not (it is stopped or busy)
    tls       the server answered, but its certificate is not trusted on this laptop

Address changes (Wi-Fi joined, VPN connected or disconnected) are watched on Windows: the agent tries the
server again at once, so the app turns green within seconds of the VPN connecting.
"""

from __future__ import annotations

import ctypes
import errno
import logging
import socket
import sys
import threading
import urllib.parse

log = logging.getLogger("iostore.netcheck")

STATES = ("ok", "office", "offline", "down", "tls")
CONNECT_TIMEOUT = 4.0
REFUSED = {errno.ECONNREFUSED, 10061}            # 10061 = WSAECONNREFUSED


def has_network() -> bool:
    """True when Windows sees any network connection (Wi-Fi, cable, mobile, VPN). Not the internet itself."""
    if sys.platform != "win32":
        return True
    try:
        flags = ctypes.c_ulong(0)
        return bool(ctypes.windll.wininet.InternetGetConnectedState(ctypes.byref(flags), 0))
    except Exception:  # noqa: BLE001 - if Windows cannot say, assume a network is there
        return True


def diagnose(server_url: str, code: str, network=has_network, resolve=socket.getaddrinfo,
             connect=socket.create_connection, known=None) -> str:
    """The state after a request failed with this ServerError code ("network" or "tls"). known(host): the server's
    last working addresses (rc.49), tried when the name cannot be looked up."""
    if code == "tls":
        return "tls"
    parts = urllib.parse.urlsplit(server_url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not network():
        return "offline"
    try:
        addrs = resolve(host, port, 0, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        ips = list(known(host)) if known else []
        if not ips:
            return "office"                       # the private name is only known inside the office network
        addrs = [(None, None, None, "", (ip, port)) for ip in ips]   # rc.49: its last working address
    for _family, _type, _proto, _name, addr in addrs[:3]:
        try:
            with connect(addr[:2], timeout=CONNECT_TIMEOUT):
                return "down"                     # the address answers: the server program is the problem
        except OSError as exc:
            if getattr(exc, "errno", None) in REFUSED or getattr(exc, "winerror", None) in REFUSED:
                return "down"                     # the machine is there, nothing listens
            continue                              # no route or no answer: try the next address
    return "office" if network() else "offline"


class AddressWatch:
    """Calls on_change() when this laptop's network addresses change (Windows: NotifyAddrChange)."""

    def __init__(self, on_change):
        self.on_change = on_change

    def run(self, stop: threading.Event) -> None:
        if sys.platform != "win32":
            stop.wait()
            return
        notify = ctypes.windll.iphlpapi.NotifyAddrChange
        while not stop.is_set():
            # NotifyAddrChange(NULL, NULL) waits until an address changes
            rc = notify(None, None)
            if stop.is_set():
                return
            if rc != 0:
                stop.wait(30)
                continue
            stop.wait(3)                          # let the new connection settle (VPN routes, DNS)
            try:
                self.on_change()
            except Exception:  # noqa: BLE001
                log.exception("Problem after a network change")
