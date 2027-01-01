#!/usr/bin/env python3
"""Run deploy/nginx/ergo-node.conf in a private network namespace and check it.

    python3 scripts/test-reverse-proxy.py [--nginx PATH] [--node PATH]

The namespace has only a loopback interface, so nothing leaves the machine and
the example's own ports are free. The checks use a stand-in for the node that
echoes what reaches it. With --node, a real node on an empty devnet database is
then checked behind the same configuration. Linux only; needs nginx, openssl,
ip and unshare.
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "deploy/nginx/ergo-node.conf"
HOST = "node.example.com"
INSIDE = "ERGO_PROXY_TEST_NAMESPACE"
# The first two IPv6 clients share a /64; the third does not.
IPV6 = ("2001:db8:1:1::a", "2001:db8:1:1::b", "2001:db8:1:2::a")
CONTEXT = ssl._create_unverified_context()


class Echo(BaseHTTPRequestHandler):
    """Answers with the request it received; holds /slow and WebSockets open."""

    protocol_version = "HTTP/1.1"

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Upgrade"):
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.end_headers()
            self.close_connection = True
            self.connection.recv(1)
            return
        if self.path == "/slow":
            time.sleep(3)
        body = json.dumps({"path": self.path, "headers": dict(self.headers)}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


def open_tls(source, host=HOST, context=CONTEXT):
    target = "::1" if ":" in source else "127.0.0.1"
    raw = socket.create_connection((target, 443), timeout=30, source_address=(source, 0))
    return context.wrap_socket(raw, server_hostname=host)


def request(path, source, *, host=HOST, headers=None, method="GET", body=None):
    """Returns (status, body); status 0 means the server closed the connection."""
    try:
        connection = http.client.HTTPSConnection(host, context=CONTEXT)
        connection.sock = open_tls(source, host)
        connection.request(method, path, body=body, headers={"Host": host, **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read()
    except (ConnectionError, http.client.HTTPException, ssl.SSLError):
        return 0, b""
    finally:
        connection.close()


def websocket(source):
    stream = open_tls(source)
    key = base64.b64encode(os.urandom(16)).decode()
    stream.sendall((f"GET /api/v1/ws HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    return stream, int(stream.recv(4096).split(b" ")[1])


def check(name, actual, expected):
    if actual != expected:
        raise SystemExit(f"FAIL {name}: expected {expected}, got {actual}")
    print(f"ok   {name}")


def statuses(path, source, count):
    return [request(path, source)[0] for _ in range(count)]


def privileged_routes():
    """Every (method, path) that needs an API key, from the node's own scope table."""
    table = (ROOT / "ergo-api/src/auth/scopes.rs").read_text(encoding="utf-8").split("const SCOPES")[1]
    routes = re.findall(r'\(\s*"([A-Z]+)",\s*"(/[^"]+)",\s*CredentialScope::', table)
    # These are public unless the operator asks for a key with [api.script] require_api_key.
    optional = ("/api/v1/script/", "/api/v1/transactions/check")
    return [(method, re.sub(r"\{\w+\}", "x", path)) for method, path in routes if not path.startswith(optional)]


def tls_version(version):
    """What a client that speaks only `version` gets from the named server."""
    context = ssl._create_unverified_context()
    context.minimum_version = context.maximum_version = version
    try:
        with open_tls("127.0.0.1", context=context) as stream:
            return stream.version()
    except (ConnectionError, ssl.SSLError):
        return None


def check_example():
    for version, name in ((ssl.TLSVersion.TLSv1_2, "TLSv1.2"), (ssl.TLSVersion.TLSv1_3, "TLSv1.3")):
        check(f"a client with only {name} connects", tls_version(version), name)

    status, body = request("/info", "127.0.0.2", headers={"api_key": "secret", "X-Forwarded-For": "127.0.0.1"})
    check("a public read reaches the node", status, 200)
    seen = {name.lower(): value for name, value in json.loads(body)["headers"].items()}
    check("the node sees the public host name", seen["host"], HOST)
    check("the API key is removed", "api_key" in seen, False)

    for path in ("/metrics", "/mining/candidate", "/node/shutdown", "/wallet/status", "/scan/listAll",
                 "/peers/connect", "/api/v1/wallet/addresses", "/api/v1/webhooks", "/api/v1/node/config",
                 "/api/v1/node/credentials/self", "/api/v1/node/shutdown", "//metrics", "/x/../metrics", "/%6detrics"):
        check(f"{path} is refused", request(path, "127.0.0.3")[0], 403)
    for path in ("/api/v1/node/host", "/api/v1/diagnostics", "/api/v1/diagnostics/reorgs", "/api/v1/wallet-sync/tip"):
        check(f"{path} is refused", request(path, "127.0.0.3")[0], 403)
    routes = privileged_routes()
    check("the scope table was read", len(routes) > 100, True)
    reached = [route for route in routes if request(route[1], "127.0.0.3", method=route[0])[0] != 403]
    check(f"all {len(routes)} routes that need a key are refused", reached, [])
    for path in ("/api/v1/node/sync", "/api/v1/node/info", "/api/v1/network/peers", "/blocks",
                 "/api/v1/chain/blocks", "/api/v1/transactions/x/status", "/api/v1/voting/votes"):
        check(f"{path} stays public", request(path, "127.0.0.3")[0], 200)
    check("a transaction can be sent", request("/api/v1/transactions/submit", "127.0.0.3", method="POST")[0], 200)
    check("another host name is dropped", request("/info", "127.0.0.4", host="other.example")[0], 0)
    check("a body over the limit is refused",
          request("/transactions", "127.0.0.4", method="POST", body=b"0" * (2 * 1024 * 1024 + 1))[0], 413)

    result = statuses("/blocks/lastHeaders/10", "127.0.0.5", 20)
    check("a heavy burst is limited", (result[0], 429 in result), (200, True))
    for index, path in enumerate(("/api/v1/boxes/storage-rent", "/api/v1/transactions/check", "/api/v1/chain/blocks",
                                  "/api/v1/mempool/transactions")):
        check(f"{path} is a heavy request", 429 in statuses(path, f"127.0.2.{index}", 10), True)
    check("the same client can still make light reads", request("/info", "127.0.0.5")[0], 200)
    check("another client is not limited", request("/blocks/lastHeaders/10", "127.0.0.6")[0], 200)
    check("a light burst is limited", 429 in statuses("/info", "127.0.0.7", 200), True)

    with ThreadPoolExecutor(30) as pool:
        result = list(pool.map(lambda _: request("/slow", "127.0.0.8")[0], range(30)))
    check("30 parallel requests from one client", (result.count(200), result.count(429)), (20, 10))

    statuses("/blocks/lastHeaders/10", IPV6[0], 20)
    check("an IPv6 neighbour shares the limit", request("/blocks/lastHeaders/10", IPV6[1])[0], 429)
    check("another IPv6 network does not", request("/blocks/lastHeaders/10", IPV6[2])[0], 200)

    sockets = [websocket("127.0.0.9") for _ in range(3)]
    check("two WebSockets per client", [status for _, status in sockets], [101, 101, 429])
    for index in range(10, 15):
        sockets += [websocket(f"127.0.0.{index}") for _ in range(2)]
    check("twelve WebSockets in total", [status for _, status in sockets].count(101), 12)
    check("the thirteenth is refused", websocket("127.0.0.15")[1], 429)
    for stream, _ in sockets:
        stream.close()

    stream = open_tls("127.0.0.16")
    stream.sendall(b"GET /info HTTP/1.1\r\nHost: ")
    started = time.monotonic()
    stream.recv(1)
    check("unfinished request headers time out in about 10 s", 8 < time.monotonic() - started < 20, True)

    plain = http.client.HTTPConnection("127.0.0.1", 80, timeout=10)
    plain.request("GET", "/info", headers={"Host": HOST})
    response = plain.getresponse()
    check("plain HTTP redirects", (response.status, response.getheader("Location")), (301, f"https://{HOST}/info"))


def busy_client():
    """One client repeats a heavy v1 read for ten seconds; another reads the tip."""
    time.sleep(3)
    stop = time.monotonic() + 10
    with ThreadPoolExecutor(1) as pool:
        def hammer():
            while time.monotonic() < stop:
                request("/api/v1/chain/blocks", "127.0.1.5")
                time.sleep(0.1)
        busy = pool.submit(hammer)
        seen = []
        while time.monotonic() < stop:
            seen.append(request("/api/v1/node/sync", "127.0.1.6")[0])
            time.sleep(0.5)
        busy.result()
    return set(seen) == {200}


def check_node(binary, work):
    config = work / "node.toml"
    config.write_text(f'network = "devnet"\n[peers]\nknown = ["127.0.0.1:9"]\nbind_addr = ""\nallow_local = true\n'
                      f'[api]\nbind = "127.0.0.1:9099"\nlocal_reverse_proxy = true\nallowed_hosts = ["{HOST}"]\n')
    with (work / "node.log").open("wb") as log:
        node = subprocess.Popen([binary, "--config", config, "--data-dir", work / "data"], stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 120
            while request("/info", "127.0.1.1")[0] != 200:
                if node.poll() is not None or time.monotonic() > deadline:
                    raise SystemExit(f"FAIL the node did not answer:\n{(work / 'node.log').read_text()[-4000:]}")
                time.sleep(1)
            check("real node: /info", "appVersion" in json.loads(request("/info", "127.0.1.2")[1]), True)
            check("real node: v1 sync", request("/api/v1/node/sync", "127.0.1.2")[0], 200)
            check("real node: dashboard", request("/", "127.0.1.2")[0], 200)
            result = statuses("/blocks/lastHeaders/10", "127.0.1.3", 20)
            check("real node: heavy burst is limited", (result[0], 429 in result), (200, True))
            check("real node: a busy client leaves budget for others", busy_client(), True)
            stream, status = websocket("127.0.1.4")
            check("real node: WebSocket upgrade", status, 101)
            stream.close()
        finally:
            node.terminate()
            node.wait(timeout=60)
    check("real node: clean stop", node.returncode, 0)


@contextmanager
def serving(command):
    """A fresh proxy, so no kept-alive connection to the stand-in survives it."""
    proxy = subprocess.Popen([*command, "-g", "daemon off;"])
    try:
        time.sleep(1)
        yield
    finally:
        proxy.terminate()
        proxy.wait(timeout=30)


def run(args):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for address in IPV6:
        subprocess.run(["ip", "-6", "address", "add", f"{address}/128", "dev", "lo", "nodad"], check=True)
    with tempfile.TemporaryDirectory(prefix="ergo-proxy-") as directory:
        work = Path(directory)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-days", "1", "-subj", f"/CN={HOST}", "-keyout", work / "privkey.pem", "-out", work / "fullchain.pem"],
                       check=True, capture_output=True)
        site = EXAMPLE.read_text(encoding="utf-8").replace("/etc/nginx/ergo-node/", f"{work}/")
        (work / "site.conf").write_text(site, encoding="utf-8")
        temporary = "".join(f"{kind}_temp_path {work}/{kind};\n" for kind in
                            ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        # Without this line, nginx before 1.23.4 offers no TLS 1.3. It stands for that default here.
        (work / "nginx.conf").write_text(
            f"user root;\nworker_processes 2;\npid {work}/nginx.pid;\nerror_log {work}/error.log;\n"
            f"events {{ worker_connections 1024; }}\nhttp {{ access_log off;\nssl_protocols TLSv1.2;\n"
            f"{temporary}include {work}/site.conf; }}\n",
            encoding="utf-8")
        command = [args.nginx, "-p", str(work), "-e", str(work / "error.log"), "-c", str(work / "nginx.conf")]
        subprocess.run([*command, "-t"], check=True)
        stub = ThreadingHTTPServer(("127.0.0.1", 9099), Echo)
        threading.Thread(target=stub.serve_forever, daemon=True).start()
        with serving(command):
            check_example()
        stub.shutdown()
        stub.server_close()
        if args.node:
            with serving(command):
                check_node(args.node, work)
    print("reverse proxy example: all checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--nginx", default=shutil.which("nginx") or "/usr/sbin/nginx")
    parser.add_argument("--node", help="ergo-node binary for the end-to-end checks")
    args = parser.parse_args()
    if INSIDE not in os.environ:
        namespace = ["unshare", "-n"] if os.geteuid() == 0 else ["unshare", "-Urn"]
        os.execvpe(namespace[0], [*namespace, sys.executable, *sys.argv], {**os.environ, INSIDE: "1"})
    run(args)


if __name__ == "__main__":
    main()
