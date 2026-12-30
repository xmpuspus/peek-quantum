"""Report an actual Python 3.15 HTTPS response to Peek on this computer."""

import argparse
import http.client
import http.server
import json
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def evidence(connection, response):
    """Call on a fresh HTTPSConnection after getresponse(), before closing the socket."""
    sock = connection.sock
    if not isinstance(sock, ssl.SSLSocket):
        raise ValueError("missing TLS connection")
    context = sock.context
    checked = (
        context.check_hostname
        and context.verify_mode == ssl.CERT_REQUIRED
        and sock.server_hostname == connection.host
        and bool(sock.get_verified_chain())
    )
    return {
        "source": "https-response",
        "host": connection.host,
        "port": sock.getpeername()[1],
        "status": response.status,
        "verified": checked,
        "resumed": sock.session_reused,
        "protocol": sock.version(),
        "group": sock.group(),
        "signature": sock.server_sigalg(),
    }


class Local(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(204)
        self.end_headers()


def request(group, work):
    # A disposable, local certificate. Neither machine-wide trust nor the network is needed.
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            "local.key",
            "-out",
            "localhost.pem",
        ],
        cwd=work,
        capture_output=True,
        check=True,
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(work / "localhost.pem", work / "local.key")
    server.set_groups(group)
    client = ssl.create_default_context(cafile=work / "localhost.pem")
    client.set_groups(group)
    with http.server.HTTPServer(("127.0.0.1", 0), Local) as service:
        service.socket = server.wrap_socket(service.socket, server_side=True)
        thread = threading.Thread(target=service.handle_request, daemon=True)
        thread.start()
        connection = http.client.HTTPSConnection("localhost", service.server_port, context=client, timeout=5)
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            result = evidence(connection, response)
            response.read()
            return result, service.server_port
        finally:
            connection.close()
            thread.join(timeout=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["X25519", "X25519MLKEM768"])
    parser.add_argument("--report", type=Path)
    parser.add_argument("--cbom", type=Path)
    args = parser.parse_args()
    if not hasattr(ssl.SSLSocket, "group"):
        parser.error("use Python 3.15 with OpenSSL 3.5 or newer")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        try:
            data, port = request(args.group, work)
        except (OSError, ValueError, subprocess.CalledProcessError, http.client.HTTPException):
            sys.exit(2)
        print(f"Local HTTPS {data['status']} | {data['protocol']} | server identity checked: {data['verified']}", flush=True)
        cmd = [
            sys.executable,
            ROOT / "session.py",
            "--expect",
            f"localhost:{port}",
            "--alias",
            "checkout",
            "--artifact",
            Path(__file__),
            "--report",
            args.report or work / "result.json",
        ]
        if args.cbom:
            cmd.extend(["--cbom", args.cbom])
        status = subprocess.run(cmd, input=json.dumps(data), text=True, check=False).returncode
        sys.exit(status if status in (0, 1) else 2)
