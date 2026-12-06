import socket
import struct
import threading

import pytest

from redteam_ai_toolkit.adapters import ad_recon
from redteam_ai_toolkit.adapters.ad_recon import _tlv, build_query, parse_response, rootdse_request
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import save_engagement


def name_bytes(name):
    return ad_recon._encode_name(name)


def dns_reply(query: bytes) -> bytes:
    ident = struct.unpack(">H", query[:2])[0]
    qname, end = ad_recon._read_name(query, 12)
    question = query[12:end + 4]
    answers = b""
    extra = b""
    count = 0
    if qname.startswith("_ldap._tcp.dc._msdcs."):
        target = name_bytes("dc1.corp.example")
        data = struct.pack(">HHH", 0, 100, 389) + target
        answers += name_bytes(qname) + struct.pack(">HHIH", 33, 1, 60, len(data)) + data
        count = 1
        extra = name_bytes("dc1.corp.example") + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1")
    header = struct.pack(">HHHHHH", ident, 0x8180, 1, count, 0, 1 if extra else 0)
    return header + question + answers + extra


@pytest.fixture
def dns_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(512)
            except OSError:
                continue
            sock.sendto(dns_reply(data), peer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield sock.getsockname()[1]
    stop.set()
    thread.join(2)
    sock.close()


def ldap_entry(attributes):
    parts = b""
    for name, values in attributes.items():
        parts += _tlv(0x30, _tlv(0x04, name.encode()) + _tlv(0x31, b"".join(_tlv(0x04, v.encode()) for v in values)))
    entry = _tlv(0x64, _tlv(0x04, b"") + _tlv(0x30, parts))
    done = _tlv(0x65, _tlv(0x0A, b"\x00") + _tlv(0x04, b"") + _tlv(0x04, b""))
    return _tlv(0x30, _tlv(0x02, b"\x01") + entry) + _tlv(0x30, _tlv(0x02, b"\x01") + done)


@pytest.fixture
def ldap_server():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    listener.settimeout(0.2)
    stop = threading.Event()
    seen = []

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            with conn:
                seen.append(conn.recv(4096))
                conn.sendall(ldap_entry({
                    "dnsHostName": ["dc1.corp.example"], "defaultNamingContext": ["DC=corp,DC=example"],
                    "domainFunctionality": ["3"], "forestFunctionality": ["7"],
                    "supportedSASLMechanisms": ["GSSAPI", "NTLM"]}))

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1], seen
    stop.set()
    thread.join(2)
    listener.close()


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("AD recon", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    save_engagement(tmp_path, engagement)
    return LiveTools(tmp_path)


def test_dns_reply_parser_reads_srv_and_glue():
    reply = dns_reply(build_query("_ldap._tcp.dc._msdcs.corp.example", 33, 7))
    parsed = parse_response(reply, 7)
    kinds = {item["type"] for item in parsed["records"]}
    assert kinds == {33, 1}
    srv = next(item for item in parsed["records"] if item["type"] == 33)
    assert (srv["port"], srv["target"]) == (389, "dc1.corp.example")
    with pytest.raises(ValueError):
        parse_response(reply, 8)
    with pytest.raises(ValueError):
        parse_response(reply[:20], 7)


def test_dns_name_loops_are_refused():
    loop = struct.pack(">HHHHHH", 1, 0x8180, 0, 1, 0, 0) + b"\xc0\x0c"
    with pytest.raises(ValueError):
        parse_response(loop, 1)


def test_srv_run_names_the_domain_controller(lab, dns_server):
    job = lab.prepare("ad-dns-srv", target="127.0.0.1", domain="corp.example", port=str(dns_server))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    assert result["result"]["controllers"] == {"dc1.corp.example": ["127.0.0.1"]}
    assert result["result"]["outcome"]["level"] == "amber"


def test_rootdse_run_reads_the_naming_context_and_flags_old_levels(lab, ldap_server):
    port, seen = ldap_server
    job = lab.prepare("ad-ldap-rootdse", target="127.0.0.1", port=str(port))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    body = result["result"]
    assert body["attributes"]["defaultNamingContext"] == ["DC=corp,DC=example"]
    assert body["functional_levels"]["domainFunctionality"]["name"] == "2008"
    assert body["outcome"]["level"] == "amber" and "out-of-support" in body["outcome"]["headline"]
    assert seen[0] == rootdse_request()


def test_rootdse_request_never_binds():
    request = rootdse_request()
    assert b"\x60" not in request[:8]  # no BindRequest tag at the start of the operation
    assert request.count(b"objectClass") == 1


def test_scope_still_decides_each_ad_tool(lab, ldap_server):
    port, _ = ldap_server
    with pytest.raises(PermissionError, match="outside"):
        lab.prepare("ad-ldap-rootdse", target="10.9.9.9", port=str(port))
    with pytest.raises(PermissionError, match="outside"):
        lab.prepare("ad-smb-posture", target="10.9.9.9")


def test_posture_uses_a_fixed_script_list_and_rates_smb_signing(tmp_path):
    xml = tmp_path / "nmap.xml"
    xml.write_text(
        '<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/>'
        '<script id="smb2-security-mode" output="Message signing enabled but not required"/>'
        '<script id="smb-protocols" output="NT LM 0.12 (SMBv1)"/></port>'
        '<port protocol="tcp" portid="88"><state state="closed"/></port></ports></host></nmaprun>')
    found = ad_recon.posture_findings(xml)["hosts"][0]
    assert found["smb_signing_required"] is False and found["smb1_offered"] is True
    assert [item["port"] for item in found["ports"]] == [445]
    args = ad_recon._posture_processes({"options": {"target": "10.0.0.5"}})[0].args
    assert "--script" in args and args[args.index("--script") + 1] == ad_recon.POSTURE_SCRIPTS
    assert "brute" not in ad_recon.POSTURE_SCRIPTS


def test_the_chain_reads_each_controller_and_skips_out_of_scope_addresses(lab, dns_server, ldap_server, monkeypatch):
    from redteam_ai_toolkit import ad_workflow

    port, _ = ldap_server
    real = ad_recon._exchange

    def with_outside(server, dns_port, query, ident):
        parsed = real(server, dns_port, query, ident)
        parsed["records"].append({"name": "dc1.corp.example", "type": 1, "section": "extra", "address": "10.9.9.9"})
        return parsed

    monkeypatch.setattr(ad_recon, "_exchange", with_outside)
    real_step = ad_workflow._step

    def step(tools, tool, node_id="", **options):
        if tool == "ad-ldap-rootdse" and options["target"] == "127.0.0.1":
            options = {**options, "port": str(port)}
        return real_step(tools, tool, node_id, **options)

    monkeypatch.setattr(ad_workflow, "_step", step)
    out = ad_workflow.run(lab.workspace, "127.0.0.1", "corp.example", posture=False, dns_port=dns_server)
    summary = out["summary"]
    assert summary["controllers"] == {"dc1.corp.example": ["10.9.9.9", "127.0.0.1"]}
    assert summary["naming_contexts"] == ["DC=corp,DC=example"]
    assert [item["target"] for item in summary["refused"]] == ["10.9.9.9"]
    assert "outside" in summary["refused"][0]["reason"]
