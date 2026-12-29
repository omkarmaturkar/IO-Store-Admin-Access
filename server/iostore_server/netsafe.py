"""Safe web requests (rc.47): the server's only way out to the internet.

Every address the server calls is Microsoft's (sign-in, Graph, SharePoint, Teams Workflows, the Store's pictures)
and fixed in the code, or a Teams link IT typed in (checked to be on logic.azure.com or powerplatform.com). The
server never opens a link that a person or a laptop sent. This module also makes sure that no answer can send the
server somewhere else (server-side request forgery):

  - https only (plain http only for a test server on this computer, and only when the caller allows it: demo data)
  - the computer it reaches must be on the internet: never this VM, the office network, a link-local address
    (169.254.x.x, where cloud VMs keep secrets) or anything else private; checked on the connection itself, after
    the name is looked up, so a name that points inside cannot pass
  - a redirect is followed only to another https address that passes the same checks (and the caller's own list of
    names, when it gives one), at most 5 times
  - with an https proxy set for the server, the proxy decides where the request goes (its address is internal, so
    that check is left to it); names and redirects are still checked

A refused request raises urllib.error.URLError, as a network failure does, so every caller's handling stays as it was.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

MAX_REDIRECTS = 5


class Refused(urllib.error.URLError):
    """A request refused before or while connecting (never sent anywhere it should not go)."""


def address_ok(ip: str) -> bool:
    """True for an address on the internet (not private, loopback, link-local, multicast or reserved)."""
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def _host_matches(host: str, hosts) -> bool:
    host = (host or "").lower().rstrip(".")
    for h in hosts:
        h = str(h).lower()
        if h.startswith("."):
            if host.endswith(h):
                return True
        elif host == h:
            return True
    return False


def check_url(url: str, hosts=None, local_ok: bool = False) -> None:
    """Raise Refused when the address may not be called (before any connection)."""
    parts = urllib.parse.urlsplit(str(url or ""))
    host = (parts.hostname or "").lower()
    if parts.scheme == "http" and local_ok and host == "127.0.0.1":
        return
    if parts.scheme != "https" or not host:
        raise Refused(f"refused: only https addresses may be called ({parts.scheme or 'no scheme'})")
    if parts.username or parts.password:
        raise Refused("refused: an address with a user name in it")
    if hosts and not _host_matches(host, hosts):
        raise Refused(f"refused: {host} is not one of the addresses this request may go to")
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None and not address_ok(str(literal)):
        raise Refused(f"refused: {host} is not an internet address")


class _CheckedHTTPSConnection(http.client.HTTPSConnection):
    """Checks the address actually reached, after the name was looked up and before anything is sent (not even the
    TLS greeting): a name pointing inside never passes. Through a proxy the proxy's address is internal: the
    proxy decides where the request goes."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        plain = self._create_connection

        def create(address, *a, **kw):
            sock = plain(address, *a, **kw)
            if self._tunnel_host:
                return sock
            try:
                peer = sock.getpeername()[0]
            except OSError as exc:
                sock.close()
                raise Refused(f"refused: the connection's address could not be read ({exc})")
            if not address_ok(peer):
                sock.close()
                raise Refused(f"refused: {address[0]} is at {peer}, not an internet address")
            return sock
        self._create_connection = create


class _CheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context=None):
        super().__init__(context=context or ssl.create_default_context())
        self._ctx = context or ssl.create_default_context()

    def https_open(self, req):
        return self.do_open(_CheckedHTTPSConnection, req, context=self._ctx)


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def __init__(self, hosts=None, local_ok: bool = False):
        super().__init__()
        self.hosts = hosts
        self.local_ok = local_ok

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, self.hosts, self.local_ok)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def urlopen(req, timeout: float = 30, hosts=None, local_ok: bool = False):
    """urllib.request.urlopen with the checks above. req: a Request or an address. hosts: the names this request
    (and its redirects) may go to, a name starting with a dot meaning that name's sub-domains."""
    url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    check_url(url, hosts, local_ok)
    handlers = [_CheckedRedirect(hosts, local_ok)]
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if not (local_ok and host == "127.0.0.1"):
        handlers.append(_CheckedHTTPSHandler())
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout)


def resolves_inside(host: str) -> bool:
    """True when a name points at an address that is not on the internet (for checks on what IT types in)."""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    return any(not address_ok(i[4][0]) for i in infos)
