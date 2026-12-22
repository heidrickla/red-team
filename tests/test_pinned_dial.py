"""The Repeater and the webhook connect to the address their guard checked, whatever DNS answers next."""
import shutil
import socket
import ssl
import subprocess
import threading
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.notifications import NotificationChannel, dispatch
from redteam_ai_toolkit.repeater import RepeaterRequest, send

NAME = "rebind.example"
CHECKED, SPARE = "8.8.8.8", "8.8.4.4"  # public to every guard; the fake network below never leaves the host
INTERNAL = "127.0.0.1"


def _repeater(workspace, url):
    engagement = Engagement(name="t", operator="analyst")
    engagement.rules_of_engagement.allowed_assets = [f"domain:{urlsplit(url).hostname}"]
    engagement.agent_controls.allow_network_actions = True
    send(workspace, engagement, RepeaterRequest(method="POST", url=url, body="{}"))


def _webhook(_workspace, url):
    result = dispatch([NotificationChannel(name="hook", kind="webhook", url=url)],
                      {"type": "finding_created", "severity": "High", "title": "t"})[0]
    if not result["ok"]:
        raise ValueError(result["error"])


both_senders = pytest.mark.parametrize("call", [_repeater, _webhook])


@contextmanager
def _server(context=None):
    hosts = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            hosts.append(self.headers["Host"])
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd = ThreadingHTTPServer((INTERNAL, 0), Handler)
    if context:
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1], hosts
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture()
def network(monkeypatch):
    """Fake DNS and routing: each lookup of a name takes the next answer, public addresses reach this host."""
    net = SimpleNamespace(answers=[[CHECKED], [INTERNAL]], down=set(), dialed=[])
    lookups = Counter()
    resolve, connect = socket.getaddrinfo, socket.socket.connect

    def getaddrinfo(host, port, *args, **kwargs):
        if not str(host).endswith(".example"):
            return resolve(host, port, *args, **kwargs)
        answer = net.answers[min(lookups[host], len(net.answers) - 1)]
        lookups[host] += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port or 0)) for ip in answer]

    def dial(sock, address):
        net.dialed.append(address[0])
        if address[0] in net.down:
            raise ConnectionRefusedError("down")
        return connect(sock, (INTERNAL, address[1]))

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", dial)
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    return net


@both_senders
def test_a_changed_dns_answer_does_not_move_the_connection(call, network, tmp_path):
    with _server() as (port, hosts):
        call(tmp_path, f"http://{NAME}:{port}/hook")
    assert network.dialed == [CHECKED]
    assert hosts == [f"{NAME}:{port}"]


@both_senders
def test_tls_names_and_verifies_the_host_on_the_checked_address(call, network, tmp_path, monkeypatch):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("OpenSSL is required only to generate the local TLS test certificate.")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}"],
                   check=True, capture_output=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    names = []
    context.sni_callback = lambda _sock, name, _context: names.append(name)
    with _server(context) as (port, hosts):
        call(tmp_path, f"https://{NAME}:{port}/hook")
        assert (network.dialed, names, hosts) == ([CHECKED], [NAME], [f"{NAME}:{port}"])
        with pytest.raises(ValueError, match="(?i)certificate verify failed"):
            call(tmp_path, f"https://other.example:{port}/hook")
    assert len(hosts) == 1


@both_senders
def test_one_internal_address_among_the_answers_is_refused_undialed(call, network, tmp_path):
    network.answers = [[CHECKED, INTERNAL]]
    with pytest.raises((PermissionError, ValueError), match="not in the authorized scope|private or loopback"):
        call(tmp_path, f"http://{NAME}/hook")
    assert network.dialed == []


@both_senders
def test_the_next_checked_address_is_tried_when_one_is_down(call, network, tmp_path):
    network.answers, network.down = [[CHECKED, SPARE], [INTERNAL]], {CHECKED}
    with _server() as (port, hosts):
        call(tmp_path, f"http://{NAME}:{port}/hook")
    assert network.dialed == [CHECKED, SPARE] and len(hosts) == 1


def test_a_checked_webhook_does_not_hand_the_name_to_a_proxy(network, tmp_path, monkeypatch):
    # A proxy would resolve the name again, out of the guard's sight.
    monkeypatch.setenv("http_proxy", "http://proxy.invalid:3128")
    with _server() as (port, hosts):
        _webhook(tmp_path, f"http://{NAME}:{port}/hook")
    assert network.dialed == [CHECKED] and len(hosts) == 1
