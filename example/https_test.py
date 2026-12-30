"""Report an actual Python 3.15 HTTPS response to Peek on this computer."""

import argparse
import http.client
import http.server
import json
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def response_with_evidence(connection):
    """Snapshot TLS before getresponse can close the socket. Only return evidence with the response."""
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
    data = {
        "source": "https-response",
        "host": connection.host,
        "port": sock.getpeername()[1],
        "verified": checked,
        "resumed": sock.session_reused,
        "protocol": sock.version(),
        "group": sock.group(),
        "signature": sock.server_sigalg(),
    }
    response = connection.getresponse()
    data["status"] = response.status
    return response, data


class Local(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(204)
        self.end_headers()


def request(group, work, handler=Local):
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
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            "local.key",
            "-out",
            "localhost.pem",
        ],
        cwd=work,
        stdin=subprocess.DEVNULL,
        timeout=10,
        capture_output=True,
        check=True,
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(work / "localhost.pem", work / "local.key")
    server.set_groups(group)
    client = ssl.create_default_context(cafile=work / "localhost.pem")
    client.set_groups(group)
    # HTTPServer resolves its name during bind. Keep this fixture independent of DNS.
    with socketserver.TCPServer(("127.0.0.1", 0), handler) as service:
        service.timeout = 5
        host, port = service.server_address
        service.socket = server.wrap_socket(service.socket, server_side=True)
        thread = threading.Thread(target=service.handle_request, daemon=True)
        thread.start()
        connection = http.client.HTTPSConnection(host, port, context=client, timeout=5)
        try:
            connection.request("GET", "/")
            response, result = response_with_evidence(connection)
            response.read()
            return result, port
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
        except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException) as error:
            print(f"STOP: local HTTPS test failed ({type(error).__name__})", file=sys.stderr)
            sys.exit(2)
        print(f"Local HTTPS {data['status']} | {data['protocol']} | server identity checked: {data['verified']}", flush=True)
        cmd = [
            sys.executable,
            ROOT / "session.py",
            "--expect",
            f"127.0.0.1:{port}",
            "--alias",
            "checkout",
            "--artifact",
            Path(__file__),
            "--report",
            args.report or work / "result.json",
        ]
        if args.cbom:
            cmd.extend(["--cbom", args.cbom])
        try:
            status = subprocess.run(cmd, input=json.dumps(data), text=True, timeout=5, check=False).returncode
        except subprocess.TimeoutExpired:
            parser.error("policy check timed out")
        sys.exit(status if status in (0, 1) else 2)
