"""Self-test for Step 10.2 (5.0.0-rc.49): the server's last working address, for when its name cannot be looked up.

    python tests/selftest_step24.py fake --agent-src <agent>      (on the VM too: --server-only; no server needed)

On a VPN whose DNS does not know the server's name (Route 53 private zone, Sophos DNS), the agent could not reach
the server although the way to it was open. Now:
 - the agent remembers the server's last working address (a file in its private folder; first from the laptop
   package, which names the address the build PC found) and uses it ONLY when the name lookup fails
 - the certificate is still checked for the server's NAME against the package's root: a wrong address fails (tls)
 - a new address is learned by itself when the name lookup works again
 - the network check ("not on the office network") tries that address too, so it says the right thing
"""

from __future__ import annotations

import argparse
import datetime
import http.server
import ipaddress
import json
import ssl
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from selftest_step2 import RESULTS, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
NAME = "ioadminaccess.iostore-selftest.test"     # .test never resolves: the name lookup always fails


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except OSError:
        return ""


def _certs(folder: Path, names: list[str]) -> tuple[str, str, str]:
    """A throw-away root and a server certificate for names (cryptography, as the VM's setup uses)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "IO Store self-test root")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    sans = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))] \
        if "localhost" in names else [x509.DNSName(n) for n in names]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_pem, crt, kpem = folder / "ca.pem", folder / "server.crt", folder / "server.key"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kpem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return str(ca_pem), str(crt), str(kpem)


class _Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok": true, "version": "self-test"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _https(crt: str, key: str):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Health)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def agent_part(args) -> None:
    sys.path.insert(0, args.agent_src)
    try:
        from iostore_agent import client as C
        from iostore_agent import netcheck
    except ImportError as exc:
        check("The agent's files are there", False, str(exc))
        return
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        # ---------------------------------------------------------------- the memory itself
        f = tmp / "server-address.json"
        mem = C.ServerAddresses(f, seed=["172.30.31.69", "not-an-address"])
        seed = mem.get(NAME)
        mem.remember(NAME, "10.49.18.200")
        mem.remember(NAME, "172.30.31.69")
        again = C.ServerAddresses(f, seed=["192.0.2.1"])
        other = again.get("another.example")
        saved = json.loads(f.read_text())
        check("The memory: the package's address first (nonsense dropped), then the address that last worked first, "
              "kept in its file and read again after a restart; another server name gets only the package's",
              seed == ["172.30.31.69"] and again.get(NAME) == ["172.30.31.69", "10.49.18.200"]
              and other == ["192.0.2.1"] and saved.get("host") == NAME, json.dumps([seed, again.get(NAME), other, saved]))

        # ---------------------------------------------------------------- the fallback over real HTTPS
        ca, crt, key = _certs(tmp, [NAME])
        srv, port = _https(crt, key)
        try:
            url = f"https://{NAME}:{port}"
            ok = C.Client(url, ca_file=ca, addresses=C.ServerAddresses(None, seed=["127.0.0.1"])).ping(timeout=8)
            try:
                C.Client(url, ca_file=ca, addresses=None).ping(timeout=8)
                plain = "answered"
            except C.ServerError as exc:
                plain = exc.code
            try:
                C.Client(url, ca_file=ca, addresses=C.ServerAddresses(None, seed=[])).ping(timeout=8)
                empty = "answered"
            except C.ServerError as exc:
                empty = exc.code
        finally:
            srv.shutdown()
        check("When the server's name cannot be looked up, the agent reaches it at its last working address (real "
              "HTTPS, the certificate checked for the name); without an address it is 'not reachable' as before",
              ok.get("ok") is True and plain == "network" and empty == "network", json.dumps([ok, plain, empty]))

        ca2, crt2, key2 = _certs(tmp / "x" if (tmp / "x").mkdir() is None else tmp, ["someone-else.example"])
        srv, port = _https(crt2, key2)
        try:
            try:
                C.Client(f"https://{NAME}:{port}", ca_file=ca2,
                         addresses=C.ServerAddresses(None, seed=["127.0.0.1"])).ping(timeout=8)
                wrong = "answered"
            except C.ServerError as exc:
                wrong = exc.code
        finally:
            srv.shutdown()
        check("A wrong address can never pass for the server: its certificate is not for the server's name (tls)",
              wrong == "tls", wrong)

        ca3, crt3, key3 = _certs(tmp / "y" if (tmp / "y").mkdir() is None else tmp, ["localhost"])
        srv, port = _https(crt3, key3)
        f3 = tmp / "learned.json"
        try:
            learned = C.ServerAddresses(f3, seed=["192.0.2.9"])
            C.Client(f"https://localhost:{port}", ca_file=ca3, addresses=learned).ping(timeout=8)
        finally:
            srv.shutdown()
        check("When the name lookup works, the address it gives is remembered first (a new address is learned by "
              "itself, also over the package's one)",
              learned.get("localhost")[:1] in (["127.0.0.1"], ["::1"]) and f3.exists(), json.dumps(learned.get("localhost")))

        # ---------------------------------------------------------------- the network check
        class Sock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def no_dns(*a, **k):
            import socket
            raise socket.gaierror(11001, "getaddrinfo failed")
        tried = []

        def connect(addr, timeout=None):
            tried.append(addr[0])
            return Sock()
        s1 = netcheck.diagnose(f"https://{NAME}", "network", network=lambda: True, resolve=no_dns, connect=connect,
                               known=lambda h: ["172.30.31.69"])
        s2 = netcheck.diagnose(f"https://{NAME}", "network", network=lambda: True, resolve=no_dns, connect=connect)
        check("The network check tries the last working address too (an answering address: the server program is "
              "the problem, not the office network); without one it says 'not on the office network' as before",
              s1 == "down" and s2 == "office" and tried == ["172.30.31.69"], json.dumps([s1, s2, tried]))

    ag = read(Path(args.agent_src) / "iostore_agent" / "agent.py")
    reg = read(Path(args.agent_src) / "iostore_agent" / "registration.py")
    cli = read(Path(args.agent_src) / "iostore_agent" / "cli.py")
    check("Every way the agent talks to the server uses it (the service, registration and joining, the command line)",
          "addresses=server_addresses(self.files)" in ag and reg.count("addresses=server_addresses(files)") == 2
          and "addresses=server_addresses(files)" in cli and "known=known" in ag)


def package_part() -> None:
    bp = ROOT.parent / "package" / "build_package.py"
    text = read(bp)
    if not text:
        return
    sys.path.insert(0, str(bp.parent))
    try:
        import build_package
    except Exception as exc:  # noqa: BLE001
        check("The package builder loads", False, str(exc))
        return
    a = build_package.server_addresses("https://ioadminaccess.infoorigin.com", ["172.30.31.69", "nonsense", "172.30.31.69"])
    b = build_package.server_addresses("https://127.0.0.1:8601", [])
    check("The laptop package names the server's address (given, or what the build PC finds); package.json carries it",
          a == ["172.30.31.69"] and b == [] and '"server_addresses": addresses' in text and "--server-address" in text,
          json.dumps([a, b]))


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("part", choices=["fake"])
    p.add_argument("--base", default="")
    p.add_argument("--data", default="")
    p.add_argument("--agent-src", default=str(ROOT.parent / "agent"))
    p.add_argument("--server-only", action="store_true")
    args = p.parse_args()
    if Path(args.agent_src, "iostore_agent", "client.py").exists():
        agent_part(args)
    package_part()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("-" * 60)
    print(f"Self-test: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
