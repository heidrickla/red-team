"""Automated Active Directory reconnaissance: DNS SRV discovery, the LDAP rootDSE and an SMB/LDAP posture scan.

Three read-only tools, each aimed at one literal in-scope IP:

* ``ad-dns-srv`` asks a DNS server (usually a domain controller) for the SRV records that locate the domain's
  LDAP, Kerberos, kpasswd and global-catalog services, plus the address records that come with them.
* ``ad-ldap-rootdse`` sends the anonymous rootDSE search every LDAP server answers. It reads the naming contexts,
  the host name and the functional levels, and nothing else: no bind, no directory object.
* ``ad-smb-posture`` runs nmap with a fixed script list (SMB signing, SMB dialects, OS discovery, LDAP rootDSE)
  against the AD ports of one IP. The scripts are not an option, so no brute-force, enumeration or exploit script
  can be selected.

None of them sends a credential. A discovered domain controller is only touched through ``ad_recon.run``, which
asks ``LiveTools.prepare`` about each address, so scope, the blocklist, the switches and deny rules apply to every
address a DNS answer names.
"""
from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Any

from redteam_ai_toolkit import noise, scope
from redteam_ai_toolkit.adapters.base import (Adapter, Field, FieldKind, PublishContext, RunContext, Task, counted,
                                              outcome, parse_xml)
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.inventory import Service
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="ad-dns-srv",
        category=ToolCategory.ACTIVE_DIRECTORY,
        risk=ToolRisk.LOW_NOISE,
        summary="Asks one in-scope DNS server for a domain's AD service records (LDAP, Kerberos, kpasswd, global catalog).",
        command_templates=["dig @<dns-server> _ldap._tcp.dc._msdcs.<domain> SRV"],
        prerequisites=["A DNS server inside the engagement scope", "The AD domain name"],
        evidence_outputs=["Domain controller names, ports and addresses"],
        safety_notes=["Five SRV queries; no zone transfer and no name guessing."],
        actions=("run",),
    ),
    ToolDefinition(
        name="ad-ldap-rootdse",
        category=ToolCategory.ACTIVE_DIRECTORY,
        risk=ToolRisk.LOW_NOISE,
        summary="Reads the anonymous LDAP rootDSE of one in-scope server: naming contexts, host name, functional levels.",
        command_templates=["ldapsearch -x -H ldap://<dc> -s base -b '' namingContexts"],
        prerequisites=["A domain controller or LDAP server inside the engagement scope"],
        evidence_outputs=["Naming contexts", "DNS host name", "Domain and forest functional levels"],
        safety_notes=["One base-scope search of the empty DN with no bind; no directory object is read."],
        actions=("run",),
    ),
    ToolDefinition(
        name="ad-smb-posture",
        category=ToolCategory.ACTIVE_DIRECTORY,
        risk=ToolRisk.NOISY,
        summary="Checks SMB signing, SMB dialects, OS discovery and the LDAP rootDSE on the AD ports of one in-scope IP.",
        command_templates=["nmap -sT -p 88,135,389,445,636,3268 --script smb2-security-mode,smb-protocols,ldap-rootdse <target>"],
        prerequisites=["Written authorization for the target asset"],
        evidence_outputs=["SMB signing state", "SMB dialects", "Open AD ports"],
        safety_notes=["The script list is fixed; no brute-force, user enumeration or exploit script runs."],
        actions=("run",),
    ),
)

DNS_TIMEOUT = 3.0
LDAP_TIMEOUT = 5.0
MAX_MESSAGE = 1 << 20
SRV_NAMES = (
    ("ldap", "_ldap._tcp.dc._msdcs.{domain}"),
    ("kerberos", "_kerberos._tcp.dc._msdcs.{domain}"),
    ("kpasswd", "_kpasswd._tcp.{domain}"),
    ("gc", "_gc._tcp.{domain}"),
    ("pdc", "_ldap._tcp.pdc._msdcs.{domain}"),
)
TYPE_A, TYPE_AAAA, TYPE_SRV = 1, 28, 33
FUNCTIONAL_LEVELS = {0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2",
                     7: "2016"}
OLD_LEVEL = 4  # 2008 R2 and older are past vendor support


# DNS -----------------------------------------------------------------------------------------------------------

def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise ValueError("A DNS label is 1 to 63 characters.")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: int, ident: int) -> bytes:
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(message: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end = -1
    for _ in range(128):
        if offset >= len(message):
            raise ValueError("DNS name runs past the message.")
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message):
                raise ValueError("DNS pointer runs past the message.")
            if end < 0:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | message[offset + 1]
            continue
        offset += 1
        if length == 0:
            return ".".join(labels), end if end >= 0 else offset
        labels.append(message[offset:offset + length].decode("ascii", "replace"))
        offset += length
    raise ValueError("DNS name has too many labels.")


def parse_response(message: bytes, ident: int) -> dict[str, Any]:
    """The answer and additional records of one reply, with the truncation flag. Raises on a malformed reply."""
    if len(message) < 12:
        raise ValueError("DNS reply is shorter than its header.")
    got, flags, questions, answers, authority, additional = struct.unpack(">HHHHHH", message[:12])
    if got != ident:
        raise ValueError("DNS reply does not match the query.")
    offset = 12
    for _ in range(questions):
        _, offset = _read_name(message, offset)
        offset += 4
    records: list[dict[str, Any]] = []
    for index in range(answers + authority + additional):
        name, offset = _read_name(message, offset)
        if offset + 10 > len(message):
            raise ValueError("DNS record runs past the message.")
        rtype, _cls, _ttl, length = struct.unpack(">HHIH", message[offset:offset + 10])
        offset += 10
        data = message[offset:offset + length]
        if len(data) != length:
            raise ValueError("DNS record data runs past the message.")
        record: dict[str, Any] = {"name": name.casefold(), "type": rtype, "section": "answer" if index < answers else "extra"}
        if rtype == TYPE_SRV and length >= 7:
            priority, weight, port = struct.unpack(">HHH", data[:6])
            record.update(priority=priority, weight=weight, port=port, target=_read_name(message, offset + 6)[0].casefold())
        elif rtype == TYPE_A and length == 4:
            record["address"] = socket.inet_ntop(socket.AF_INET, data)
        elif rtype == TYPE_AAAA and length == 16:
            record["address"] = socket.inet_ntop(socket.AF_INET6, data)
        records.append(record)
        offset += length
    return {"rcode": flags & 0xF, "truncated": bool(flags & 0x0200), "records": records}


def _exchange(server: str, port: int, query: bytes, ident: int) -> dict[str, Any]:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(DNS_TIMEOUT)
        udp.sendto(query, (server, port))
        reply, _ = udp.recvfrom(4096)
    parsed = parse_response(reply, ident)
    if not parsed["truncated"]:
        return parsed
    with socket.create_connection((server, port), timeout=DNS_TIMEOUT) as tcp:
        tcp.sendall(struct.pack(">H", len(query)) + query)
        head = _recv_exact(tcp, 2)
        return parse_response(_recv_exact(tcp, struct.unpack(">H", head)[0]), ident)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ValueError("The server closed the connection early.")
        data += chunk
    return data


def _srv(context: RunContext) -> dict[str, Any]:
    server, port, domain = context.options["target"], context.options["port"], context.options["domain"].lower()
    found: dict[str, list[dict[str, Any]]] = {}
    hosts: dict[str, set[str]] = {}
    errors: dict[str, str] = {}
    for ident, (label, template) in enumerate(SRV_NAMES, 1):
        context.checkpoint()
        name = template.format(domain=domain)
        try:
            parsed = _exchange(server, port, build_query(name, TYPE_SRV, ident), ident)
        except (OSError, ValueError) as exc:
            errors[label] = str(exc) or type(exc).__name__
            continue
        entries = [{"priority": item["priority"], "weight": item["weight"], "port": item["port"], "target": item["target"]}
                   for item in parsed["records"] if item["type"] == TYPE_SRV and item["name"] == name]
        found[label] = sorted(entries, key=lambda item: (item["priority"], item["target"]))
        for item in parsed["records"]:
            if item["type"] in (TYPE_A, TYPE_AAAA) and "address" in item:
                hosts.setdefault(item["name"], set()).add(item["address"])
        context.save({"domain": domain, "records": found})
    controllers = sorted({entry["target"] for entries in found.values() for entry in entries})
    addresses = {name: sorted(hosts.get(name, ())) for name in controllers}
    count = len(controllers)
    if not found:
        rating = outcome("grey", f"No SRV answer from {server} for {domain}.")
    elif count:
        rating = outcome("amber", f"{counted(count, 'domain controller')} named for {domain} by {server}.")
    else:
        rating = outcome("green", f"{server} holds no AD service records for {domain}.")
    return {"target": server, "domain": domain, "records": found, "controllers": addresses, "errors": errors,
            "outcome": rating}


# LDAP ----------------------------------------------------------------------------------------------------------

def _tlv(tag: int, body: bytes) -> bytes:
    length = len(body)
    if length < 0x80:
        head = bytes([tag, length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        head = bytes([tag, 0x80 | len(raw)]) + raw
    return head + body


def rootdse_request(message_id: int = 1) -> bytes:
    attributes = (b"namingContexts", b"defaultNamingContext", b"rootDomainNamingContext", b"configurationNamingContext",
                  b"schemaNamingContext", b"dnsHostName", b"serverName", b"ldapServiceName", b"domainFunctionality",
                  b"forestFunctionality", b"domainControllerFunctionality", b"supportedLDAPVersion",
                  b"supportedSASLMechanisms", b"isGlobalCatalogReady")
    search = (_tlv(0x04, b"") + _tlv(0x0A, b"\x00") + _tlv(0x0A, b"\x00") + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x05")
              + _tlv(0x01, b"\x00") + _tlv(0x87, b"objectClass") + _tlv(0x30, b"".join(_tlv(0x04, a) for a in attributes)))
    return _tlv(0x30, _tlv(0x02, bytes([message_id])) + _tlv(0x63, search))


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("LDAP element is cut off.")
    tag, first = data[offset], data[offset + 1]
    offset += 2
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("LDAP element has a bad length.")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    if offset + length > len(data):
        raise ValueError("LDAP element runs past the message.")
    return tag, data[offset:offset + length], offset + length


def _children(body: bytes) -> list[tuple[int, bytes]]:
    out, offset = [], 0
    while offset < len(body):
        tag, value, offset = _read_tlv(body, offset)
        out.append((tag, value))
    return out


def parse_search_message(message: bytes) -> tuple[str, Any]:
    """('entry', {attribute: [values]}), ('done', result code) or ('other', None) for one LDAPMessage."""
    tag, body, _ = _read_tlv(message, 0)
    if tag != 0x30:
        raise ValueError("Not an LDAP message.")
    parts = _children(body)
    if len(parts) < 2:
        raise ValueError("LDAP message is incomplete.")
    op_tag, op = parts[1]
    if op_tag == 0x64:
        attributes: dict[str, list[str]] = {}
        fields = _children(op)
        for attribute in _children(fields[1][1]) if len(fields) > 1 else []:
            name_value = _children(attribute[1])
            if len(name_value) < 2:
                continue
            name = name_value[0][1].decode("utf-8", "replace")
            attributes[name] = [value.decode("utf-8", "replace") for _, value in _children(name_value[1][1])]
        return "entry", attributes
    if op_tag == 0x65:
        result = _children(op)
        return "done", int.from_bytes(result[0][1], "big") if result else -1
    return "other", None


def _read_message(sock: socket.socket) -> bytes:
    head = _recv_exact(sock, 2)
    extra = b""
    length = head[1]
    if length & 0x80:
        extra = _recv_exact(sock, length & 0x7F)
        length = int.from_bytes(extra, "big")
    if length > MAX_MESSAGE:
        raise ValueError("LDAP message is larger than the limit.")
    return head + extra + _recv_exact(sock, length)


def _rootdse(context: RunContext) -> dict[str, Any]:
    server, port = context.options["target"], context.options["port"]
    context.checkpoint()
    entry: dict[str, list[str]] = {}
    code = -1
    with socket.create_connection((server, port), timeout=LDAP_TIMEOUT) as sock:
        sock.settimeout(LDAP_TIMEOUT)
        sock.sendall(rootdse_request())
        for _ in range(4):
            kind, value = parse_search_message(_read_message(sock))
            if kind == "entry":
                entry = value
            elif kind == "done":
                code = value
                break
    first = {key: values[0] for key, values in entry.items() if values}
    levels = {name: _level(first.get(name)) for name in
              ("domainFunctionality", "forestFunctionality", "domainControllerFunctionality") if name in first}
    result: dict[str, Any] = {"target": server, "port": port, "result_code": code, "attributes": entry,
                              "functional_levels": levels, "anonymous_rootdse": bool(entry)}
    if not entry:
        result["outcome"] = outcome("grey", f"{server}:{port} returned no rootDSE (result code {code}).")
        return result
    host = first.get("dnsHostName", "an LDAP server")
    old = [name for name, level in levels.items() if level["number"] is not None and level["number"] <= OLD_LEVEL]
    if old:
        result["outcome"] = outcome("amber", f"{host} answers anonymously; {', '.join(old)} at an out-of-support level.")
    else:
        result["outcome"] = outcome("amber", f"{host} answers the anonymous rootDSE search.")
    return result


def _level(value: str | None) -> dict[str, Any]:
    try:
        number = int(str(value))
    except ValueError:
        return {"number": None, "name": str(value)}
    return {"number": number, "name": FUNCTIONAL_LEVELS.get(number, f"level {number}")}


# nmap posture --------------------------------------------------------------------------------------------------

NMAP = Binary("nmap", ("--version",), r"Nmap version \d")
POSTURE_PORTS = (88, 135, 139, 389, 445, 464, 636, 3268, 3269)
POSTURE_SCRIPTS = "smb2-security-mode,smb-protocols,smb-os-discovery,ldap-rootdse"


def _posture_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    target = job["options"]["target"]
    args = (*(("-6",) if ":" in target else ()), "-sT", "-Pn", "-n", "--max-retries", "1", "--max-rate", "20",
            "--host-timeout", "120s", "-p", ",".join(map(str, POSTURE_PORTS)), "--script", POSTURE_SCRIPTS,
            "--script-timeout", "30s", "-oX", "nmap.xml", target)
    return (ProcessSpec(noise.tune("nmap", args), binary=NMAP, outputs=(Output("nmap.xml"),), timeout=150),)


def _signing_required(output: str) -> bool | None:
    """True for "signing enabled and required", False for "enabled but not required" or disabled, None without the script."""
    text = output.lower()
    if not text:
        return None
    return "required" in text and "not required" not in text and "disabled" not in text


def posture_findings(path: Path) -> dict[str, Any]:
    """Open AD ports and the script results: SMB signing, dialects, OS and rootDSE text, per reported host."""
    hosts = []
    for host in parse_xml(path).findall("host"):
        address = next((a.get("addr", "") for a in host.findall("address") if a.get("addrtype") != "mac"), "")
        ports = []
        scripts: dict[str, str] = {}
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            service = port.find("service")
            ports.append({"port": int(port.get("portid", "0")), "protocol": port.get("protocol", "tcp"),
                          "service": service.get("name", "") if service is not None else ""})
            for script in port.findall("script"):
                scripts[script.get("id", "")] = script.get("output", "")
        for script in host.findall("./hostscript/script"):
            scripts[script.get("id", "")] = script.get("output", "")
        signing = scripts.get("smb2-security-mode", "")
        hosts.append({"address": address, "ports": ports, "scripts": scripts,
                      "smb_signing_required": _signing_required(signing),
                      "smb1_offered": "nt lm 0.12" in scripts.get("smb-protocols", "").lower()})
    return {"hosts": hosts}


def _posture_parse(context: PublishContext) -> dict[str, Any]:
    found = posture_findings(context.run_dir / "nmap.xml")
    target = context.options["target"]
    for item in found["hosts"]:
        asset = context.asset_for(item["address"], tags=["ad-posture"]) if item["address"] else None
        if asset is None:
            continue
        for entry in item["ports"]:
            if not any(s.protocol == entry["protocol"] and s.port == entry["port"] for s in asset.services):
                asset.services.append(Service(entry["service"] or "unknown", entry["protocol"], entry["port"],
                                              notes=f"Observed by tool-run:{context.job['id']}"))
    here = next((item for item in found["hosts"] if scope.host_of(item["address"]) == target), None)
    if here is None:
        rating = outcome("grey", f"Nmap reported no host for {target}.")
    else:
        issues = []
        if here["smb_signing_required"] is False:
            issues.append("SMB signing is not required")
        if here["smb1_offered"]:
            issues.append("SMB1 is offered")
        if issues:
            rating = outcome("red", f"{target}: {' and '.join(issues)}.")
        elif here["ports"]:
            rating = outcome("amber", f"{counted(len(here['ports']), 'open AD port')} on {target}.")
        else:
            rating = outcome("green", f"No open AD port on {target}.")
    return {"target": target, "posture": found, "outcome": rating}


TARGET_IP = Field("target", FieldKind.IP, "Target IP")
ADAPTERS = (
    Adapter("ad-dns-srv", "run",
            fields=(TARGET_IP, Field("domain", FieldKind.SERVER_NAME, "AD domain name"),
                    Field("port", FieldKind.PORT, "DNS port", required=False, default="53")),
            network=True, native=_srv,
            task=Task("ad-dns", "Find domain controllers (DNS)", "Five SRV queries to one DNS server; no zone transfer.")),
    Adapter("ad-ldap-rootdse", "run",
            fields=(TARGET_IP, Field("port", FieldKind.PORT, "LDAP port", required=False, default="389")),
            network=True, native=_rootdse,
            task=Task("ad-ldap", "Read the LDAP rootDSE", "One anonymous base search of the empty DN; no bind.")),
    Adapter("ad-smb-posture", "run", fields=(TARGET_IP,), network=True, processes=_posture_processes,
            binaries=(NMAP,), parse=_posture_parse,
            task=Task("ad-smb", "Check SMB and LDAP posture", "Fixed nmap scripts for SMB signing, dialects and rootDSE.")),
)
