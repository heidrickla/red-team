"""Native operations: in-process probes and local analysis on the console host.

Network probes use literal IPs only, so no DNS, proxies, redirects or inferred
targets can expand scope.
"""
from __future__ import annotations

import hashlib
import http.client
import io
import re
import socket
import ssl
import time
from typing import Any, Callable

from redteam_ai_toolkit.adapters.base import (Adapter, Field, FieldKind, PublishContext, RunContext, Task, counted,
                                              origin_parts, outcome)
from redteam_ai_toolkit.attack import AttackMapper
from redteam_ai_toolkit.inventory import Service
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

SOCKET_TIMEOUT = 2

TOOLS = (
    ToolDefinition(
        name="tcp-connect", category=ToolCategory.NETWORK, risk=ToolRisk.LOW_NOISE,
        summary="Connect to up to 32 selected TCP ports on one authorized IP and record real observations.",
        evidence_outputs=["Open, refused and unknown ports", "Connection timings", "Inventory updates"],
        actions=("run",),
    ),
    ToolDefinition(
        name="http-inspect", category=ToolCategory.WEB, risk=ToolRisk.LOW_NOISE,
        summary="Inspect one HTTP HEAD response from an authorized IP origin without following redirects.",
        evidence_outputs=["HTTP status", "Selected response headers", "Header review observations"],
        actions=("run",),
    ),
    ToolDefinition(
        name="tls-inspect", category=ToolCategory.CRYPTO, risk=ToolRisk.LOW_NOISE,
        summary="Inspect the negotiated TLS session, certificate fingerprint and IP identity verification.",
        evidence_outputs=["TLS version and cipher", "Certificate SHA-256", "Verification result"],
        actions=("run",),
    ),
    ToolDefinition(
        name="file-hash", category=ToolCategory.EVIDENCE, risk=ToolRisk.PASSIVE,
        summary="Snapshot a local file up to 8 MiB and record its SHA-256 and size.",
        evidence_outputs=["SHA-256", "Byte count", "Preserved input snapshot"],
        actions=("run",),
    ),
    ToolDefinition(
        name="report-builder",
        category=ToolCategory.REPORTING,
        risk=ToolRisk.PASSIVE,
        summary="Generate structured report sections from reviewed findings and evidence.",
        command_templates=[],
        prerequisites=["Reviewed findings", "Linked evidence"],
        evidence_outputs=["Executive summary", "Technical findings", "Remediation plan"],
        safety_notes=["Clearly distinguish observed facts from analyst judgment."],
        actions=("run",),
    ),
    ToolDefinition(
        name="mitre-attack",
        category=ToolCategory.KNOWLEDGE,
        risk=ToolRisk.PASSIVE,
        summary="Map observations and findings to MITRE ATT&CK techniques.",
        command_templates=[],
        prerequisites=["Validated observation or finding"],
        evidence_outputs=["Technique mappings", "Tactic context"],
        safety_notes=["Mappings should support reporting, not justify out-of-scope activity."],
        actions=("run",),
    ),
)


def _tcp(context: RunContext) -> dict[str, Any]:
    target = context.options["target"]
    observations: list[dict[str, Any]] = []
    for port in context.options["ports"]:
        context.checkpoint()
        started = time.monotonic()
        try:
            with socket.create_connection((target, port), timeout=SOCKET_TIMEOUT):
                state, detail = "open", "TCP connection accepted; application not identified."
        except ConnectionRefusedError:
            state, detail = "closed", "TCP connection refused."
        except OSError as exc:
            state, detail = "unknown", str(exc)
        observations.append({"port": port, "state": state, "detail": detail,
                             "elapsed_ms": round((time.monotonic() - started) * 1000)})
        context.save({"target": target, "ports": observations})
    return {"target": target, "ports": observations, "outcome": _tcp_rating(target, observations)}


def _tcp_rating(target: str, observations: list[dict[str, Any]]) -> dict[str, str]:
    """amber for an open port, which is worth reading; a connection confirms no weakness, so never red."""
    checked = len(observations)
    opened = sum(item["state"] == "open" for item in observations)
    silent = sum(item["state"] == "unknown" for item in observations)
    if opened:
        return outcome("amber", f"{counted(opened, 'open TCP port')} of {checked} checked on {target}.")
    if silent:
        return outcome("grey", f"No open TCP port on {target}; {silent} of {checked} gave no answer.")
    return outcome("green", f"No open TCP port among the {checked} checked on {target}.")


def _http(context: RunContext) -> dict[str, Any]:
    target = context.options["target"]
    scheme, address, port = origin_parts(target)
    connection_class = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    connection = connection_class(address, port, timeout=SOCKET_TIMEOUT)
    try:
        connection.connect()
        context.checkpoint()
        connection.request("HEAD", "/", headers={"User-Agent": "RedTeamAIToolkit/0.1", "Connection": "close"})
        connection.sock.settimeout(0.1)
        response = bytearray()
        deadline = time.monotonic() + 8
        # Short reads make Stop interruptible even when a server continually
        # drips partial headers. A buffered readline timeout is not sufficient.
        while b"\r\n\r\n" not in response:
            context.checkpoint(wait_for_resume=False)
            if time.monotonic() > deadline:
                raise TimeoutError("HTTP inspection exceeded its 8-second response limit.")
            if len(response) >= 65536:
                raise ValueError("HTTP headers exceeded 64 KiB.")
            try:
                chunk = connection.sock.recv(min(4096, 65536 - len(response)))
            except socket.timeout:
                continue
            if not chunk:
                raise ValueError("HTTP server closed before completing its headers.")
            response.extend(chunk)
        first, header_bytes = bytes(response).split(b"\r\n", 1)
        match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})[^\r\n]*", first)
        if not match:
            raise ValueError("Invalid HTTP response status line.")
        parsed_headers = http.client.parse_headers(io.BytesIO(header_bytes.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"))
        # Do not persist cookies, authentication challenges, or response bodies.
        allowed = {"server", "content-type", "strict-transport-security", "content-security-policy",
                   "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"}
        headers = {key.lower(): value for key, value in parsed_headers.items() if key.lower() in allowed}
        missing = sorted({"content-security-policy", "x-content-type-options", "referrer-policy"} - set(headers))
        status = int(match[1])
        rating = (outcome("amber", f"HTTP {status} from {target}, missing {', '.join(missing)}.") if missing
                  else outcome("green", f"HTTP {status} from {target} with the checked security headers present."))
        return {"target": target, "method": "HEAD", "status": status, "headers": headers, "missing_headers": missing,
                "note": "One response only. Redirects are not followed. Missing headers are observations, not confirmed vulnerabilities.",
                "outcome": rating}
    finally:
        connection.close()


def _tls(context: RunContext) -> dict[str, Any]:
    address, port = context.options["target"], context.options["port"]
    result: dict[str, Any] = {"target": address, "port": port}
    try:
        return _tls_handshake(address, port, ssl.create_default_context(), result | {"certificate_verified": True})
    except ssl.SSLCertVerificationError as exc:
        result.update(certificate_verified=False, verification_error=exc.verify_message)
        context.checkpoint()
        # A separate inspection connection records the untrusted certificate;
        # this never converts a verification failure into a trust assertion.
        untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        untrusted.check_hostname = False
        untrusted.verify_mode = ssl.CERT_NONE
        return _tls_handshake(address, port, untrusted, result)


def _tls_handshake(address: str, port: int, context: ssl.SSLContext, result: dict[str, Any]) -> dict[str, Any]:
    with socket.create_connection((address, port), timeout=SOCKET_TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=address) as secure:
            certificate = secure.getpeercert(binary_form=True) or b""
            result.update(protocol=secure.version(), cipher=secure.cipher(),
                          certificate_sha256=hashlib.sha256(certificate).hexdigest(),
                          certificate=secure.getpeercert(),
                          note="Negotiated TLS session only; does not enumerate all server protocols or ciphers. Identity checked against the supplied IP.")
            result["outcome"] = _tls_rating(result)
            return result


OLD_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})


def _tls_rating(result: dict[str, Any]) -> dict[str, str]:
    where, protocol = f"{result['target']}:{result['port']}", result.get("protocol") or "TLS"
    if not result.get("certificate_verified"):
        reason = result.get("verification_error") or "unverified"
        return outcome("amber", f"{protocol} on {where}; the certificate did not verify ({reason}).")
    if protocol in OLD_PROTOCOLS:
        return outcome("amber", f"{protocol} negotiated on {where}, an outdated protocol.")
    return outcome("green", f"{protocol} on {where} with a certificate that verified against the IP.")


def _file_hash(context: RunContext) -> dict[str, Any]:
    size = (context.run_dir / "input.bin").stat().st_size
    return {"input_sha256": context.job["inputs"]["input.bin"], "bytes": size,
            "outcome": outcome("grey", f"SHA-256 recorded for {counted(size, 'byte')}; a hash is not rated.")}


def _inventory(service: str, probed_port: Callable[[dict[str, Any]], int | None]):
    def parse(context: PublishContext) -> dict[str, Any]:
        """Record the probed address and the ports it answered on as inventory."""
        address = context.targets[0].value
        open_ports = [item["port"] for item in context.result.get("ports", []) if item["state"] == "open"]
        port = probed_port(context.options)
        if port is not None:
            open_ports.append(port)
        if not open_ports:
            return {}
        asset = context.asset_for(address)
        if asset is None:
            context.refuse(len(open_ports))
            return {}
        for number in open_ports:
            if not any(item.protocol == "tcp" and item.port == number for item in asset.services):
                asset.services.append(Service(service, "tcp", number, notes=f"Observed by tool-run:{context.job['id']}"))
        return {}
    return parse


def _report(context: PublishContext) -> dict[str, Any]:
    from redteam_ai_toolkit.live_tools import LiveTools  # live_tools imports the adapters; the cycle is broken here

    report = context.add_file("report.md")
    runs = LiveTools(context.run_dir.parent.parent).list(limit=None)
    report.write_text(generate_markdown_report(context.engagement, runs), encoding="utf-8")
    findings, evidence = len(context.engagement.findings), len(context.engagement.evidence)
    return {"report_path": str(report), "findings": findings, "evidence": evidence,
            "outcome": outcome("grey", f"Report written with {counted(findings, 'finding')} and "
                                       f"{counted(evidence, 'evidence record')}; a report is not rated.")}


def _attack(context: PublishContext) -> dict[str, Any]:
    engagement = context.engagement
    suggestions = {finding.id: [item.to_json() for item in AttackMapper().suggest_for_finding(engagement, finding.id)]
                   for finding in engagement.findings}
    total = sum(len(items) for items in suggestions.values())
    return {"suggestions": suggestions, "note": "Heuristic suggestions only; mappings require analyst confirmation.",
            "outcome": outcome("grey", f"{counted(total, 'suggested technique')} for {counted(len(suggestions), 'finding')}; "
                                       "suggestions are not rated.")}


TARGET_IP = Field("target", FieldKind.IP, "Target IP")
ADAPTERS = (
    Adapter("tcp-connect", "run", fields=(TARGET_IP, Field("ports", FieldKind.PORTS, "TCP ports", required=False,
                                                            default="22,80,443", maximum=32)),
            network=True, native=_tcp, parse=_inventory("unknown", lambda options: None),
            task=Task("ports", "Check exposed ports", "Bounded TCP connections; a port number does not identify software.")),
    Adapter("http-inspect", "run", fields=(Field("target", FieldKind.ORIGIN, "HTTP origin"),),
            network=True, native=_http, parse=_inventory("http", lambda options: origin_parts(options["target"])[2]),
            task=Task("http", "Inspect HTTP headers", "HEAD response metadata only; no crawl or redirect following.")),
    Adapter("tls-inspect", "run", fields=(TARGET_IP, Field("port", FieldKind.PORT, "TLS port", required=False, default="443")),
            network=True, native=_tls, parse=_inventory("tls", lambda options: options["port"]),
            task=Task("tls", "Check TLS", "Inspect the handshake and certificate; not application decryption.")),
    Adapter("file-hash", "run", fields=(Field("path", FieldKind.LOCAL_FILE, "Local input file", snapshot="input.bin"),),
            native=_file_hash, followups=False,
            task=Task("hash", "Hash a local file", "Compute SHA-256 for an existing local file.")),
    Adapter("report-builder", "run", parse=_report, followups=False),
    Adapter("mitre-attack", "run", parse=_attack, followups=False),
)
