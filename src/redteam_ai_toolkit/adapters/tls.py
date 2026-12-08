"""TLS configuration review: testssl.sh and sslyze, each against one IP and port."""
from __future__ import annotations

import json
from typing import Any

from redteam_ai_toolkit.adapters.base import Adapter, Field, FieldKind, PublishContext, counted, outcome, severity_level
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="testssl",
        category=ToolCategory.CRYPTO,
        risk=ToolRisk.LOW_NOISE,
        summary="Tests the TLS protocols, ciphers, certificate and known TLS vulnerabilities of one in-scope IP and port with testssl.sh.",
        command_templates=["testssl.sh --jsonfile-pretty <output.json> <host:port>"],
        prerequisites=["In-scope TLS endpoint"],
        evidence_outputs=["TLS findings", "Certificate metadata", "Cipher/protocol support"],
        safety_notes=["Use targeted endpoints; avoid broad TLS sweeps without approval."],
        actions=("run",),
    ),
    ToolDefinition(
        name="sslyze",
        category=ToolCategory.CRYPTO,
        risk=ToolRisk.LOW_NOISE,
        summary="Checks the TLS versions, certificate chain and known TLS vulnerabilities of one in-scope IP and port with sslyze.",
        command_templates=["sslyze --json_out <output.json> <host:port>"],
        prerequisites=["In-scope TLS endpoint"],
        evidence_outputs=["TLS scan JSON", "Certificate chain details", "Protocol/cipher support"],
        safety_notes=["Use as configuration evidence, not proof of exploitability by itself."],
        actions=("run",),
    ),
)

TESTSSL = Binary("testssl.sh", ("--version",), r"(?s)testssl\.sh.*3\.2\.5")
# sslyze has no --version flag; its help text opens with the version.
SSLYZE = Binary("sslyze", ("--help",), r"SSLyze version 6\.3\.1")
STARTTLS = ("smtp", "imap", "pop3", "ftp", "ldap")
SSLYZE_COMMANDS = ("--certinfo", "--sslv2", "--sslv3", "--tlsv1", "--tlsv1_1", "--tlsv1_2", "--tlsv1_3", "--compression",
                   "--reneg", "--openssl_ccs", "--fallback", "--heartbleed", "--robot")
MAX_ITEMS = 200
FINDING_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"}
PROTOCOL_IDS = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLS 1.0", "TLS1_1": "TLS 1.1", "TLS1_2": "TLS 1.2", "TLS1_3": "TLS 1.3"}
TLS_VERSIONS = {"ssl_2_0": "SSLv2", "ssl_3_0": "SSLv3", "tls_1_0": "TLS 1.0", "tls_1_1": "TLS 1.1",
                "tls_1_2": "TLS 1.2", "tls_1_3": "TLS 1.3"}
# Old protocols that count as a weakness when a server accepts them.
WEAK_VERSIONS = {"SSLv2": "HIGH", "SSLv3": "HIGH", "TLS 1.0": "MEDIUM", "TLS 1.1": "MEDIUM"}


def _address(job: dict[str, Any]) -> str:
    ip, port = job["options"]["target"], job["options"]["port"]
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


# full: every check testssl groups under --vulnerable. light: protocols, certificate and preference, and only the
# vulnerability checks that read the handshake; no Heartbleed, CCS, Ticketbleed or ROBOT probes (malformed or
# memory-reading records), no renegotiation test (a DoS-class check) and no per-protocol cipher sweep.
TESTSSL_CHECKS = {
    "full": ("--protocols", "--server-defaults", "--cipher-per-proto", "--vulnerable"),
    "light": ("--protocols", "--server-defaults", "--server-preference", "--compression", "--breach", "--poodle",
              "--tls-fallback", "--sweet32", "--beast", "--lucky13", "--freak", "--logjam", "--drown", "--rc4"),
}


def _testssl_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    starttls = options.get("starttls")
    checks = TESTSSL_CHECKS[options.get("checks", "full")]
    # A server name makes the URI <name>:<port> with --ip pinning the connection to the target IP, so the name goes
    # out as SNI and the certificate is checked against it; without one the URI is the IP itself.
    name = options.get("server_name")
    endpoint = (("--ip", options["target"], f"{name}:{options['port']}") if name else (_address(job),))
    # Named check groups only; never --file or --mode parallel.
    # --nodns none: the target is an IP, so testssl looks up no A, PTR or CAA record, for the name either.
    args = ("--jsonfile-pretty", "testssl.json", "--quiet", "--color", "0", "--warnings", "batch",
            "--connect-timeout", "10", "--openssl-timeout", "10", "--nodns", "none",
            *(("--add-ca", options["ca_bundle"]) if options.get("ca_bundle") else ()),
            *(("--starttls", starttls) if starttls else ()), *checks, *endpoint)
    return (ProcessSpec(args, binary=TESTSSL, outputs=(Output("testssl.json"),), timeout=900,
                        ok_exit_codes=frozenset({0, 8})),)


def _flatten(raw: Any) -> list[dict[str, Any]]:
    """Every finding row, whether the file is the pretty form (sections under scanResult) or the flat list."""
    rows: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        for scan in raw.get("scanResult", []):
            for section, items in scan.items():
                if isinstance(items, list):
                    rows += [{**item, "section": section} for item in items if isinstance(item, dict)]
    elif isinstance(raw, list):
        rows = [item for item in raw if isinstance(item, dict)]
    return rows


def parse_testssl(raw: Any) -> dict[str, Any]:
    rows = _flatten(raw)
    by_id = {str(row.get("id")): str(row.get("finding", "")) for row in rows}
    protocols = [label for key, label in PROTOCOL_IDS.items() if by_id.get(key, "").lower().startswith("offered")]
    evidence = [{"id": row.get("id", ""), "severity": str(row.get("severity", "")).upper(), "finding": str(row.get("finding", ""))[:500],
                 "section": row.get("section", "")}
                for row in rows if str(row.get("severity", "")).upper() in FINDING_SEVERITIES]
    grade = by_id.get("overall_grade", "")
    # clientProblemN entries sit beside scanResult and qualify the whole scan, e.g. that an IP target makes trust unreliable.
    problems = [item for key, items in (raw.items() if isinstance(raw, dict) else ()) if key.startswith("clientProblem")
                and isinstance(items, list) for item in items if isinstance(item, dict)]
    summary = {"protocols_offered": protocols,
               "certificate": {"subject": by_id.get("cert_commonName", ""),
                               "issuer": by_id.get("cert_caIssuers", ""),
                               "expires": by_id.get("cert_notAfter", ""),
                               "sha256": by_id.get("cert_fingerprintSHA256", "")},
               "grade": grade if grade not in {"", "-"} else "",
               "findings": len(evidence),
               "scanner_warnings": [str(item.get("finding", ""))[:300] for item in problems][:20]}
    return {"summary": summary, "evidence": evidence[:MAX_ITEMS], "evidence_truncated": len(evidence) > MAX_ITEMS}


def _rating(tool: str, address: str, protocols: list[str], evidence: list[dict[str, Any]], total: int) -> dict[str, str]:
    """grey when the scan saw no TLS at all; otherwise rated by the most severe weakness row."""
    if not protocols and not evidence:
        return outcome("grey", f"{tool} reported no TLS protocol at {address}.")
    if not evidence:
        return outcome("green", f"No TLS weakness at {address}.")
    severities = [str(row["severity"]) for row in evidence]
    worst = next((name for name in ("CRITICAL", "HIGH", "MEDIUM", "WARN", "LOW") if name in severities), severities[0])
    return outcome(severity_level(severities), f"{counted(total, 'TLS weakness')} at {address}, the highest {worst.lower()}.")


def _testssl_parse(context: PublishContext) -> dict[str, Any]:
    raw = json.loads((context.run_dir / "testssl.json").read_text(encoding="utf-8"))
    steps = context.result.get("steps", [])
    exit_code = steps[0]["exit_code"] if steps else 0
    if exit_code == 8:
        scans = raw.get("scanResult") if isinstance(raw, dict) else None
        scan = scans[0] if isinstance(scans, list) and scans else None
        if not isinstance(scan, dict) or not all(scan.get(section) for section in
                                                      ("protocols", "serverDefaults", "vulnerabilities")):
            raise ValueError("testssl exited 8 without a usable TLS report.")
    parsed = parse_testssl(raw)
    summary = parsed["summary"]
    if exit_code == 8:
        summary["scanner_exit_code"] = exit_code
        summary["scanner_warnings"].append("testssl exited 8 after writing a TLS report; review scanner coverage.")
    parsed["outcome"] = _rating("testssl", _address(context.job), summary["protocols_offered"], parsed["evidence"],
                                summary["findings"])
    return parsed


def _sslyze_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    # Mozilla compliance checking is off, since a failing check exits non-zero and would discard the scan. With it
    # off sslyze queues no scan command by itself, so each one the parser reads is named.
    args = ("--json_out", "sslyze.json", "--quiet", "--mozilla_config=disable", *SSLYZE_COMMANDS, _address(job))
    return (ProcessSpec(args, binary=SSLYZE, outputs=(Output("sslyze.json"),), timeout=600),)


def _name(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("rfc4514_string") or value.get("value") or "")
    return str(value or "")


def parse_sslyze(raw: dict[str, Any]) -> dict[str, Any]:
    accepted: list[str] = []
    chain: list[dict[str, str]] = []
    evidence: list[dict[str, Any]] = []

    def flag(identifier: str, severity: str, finding: str) -> None:
        evidence.append({"id": identifier, "severity": severity, "finding": finding})

    for server in raw.get("server_scan_results", []):
        results = server.get("scan_result") or {}
        for command, label in TLS_VERSIONS.items():
            attempt = results.get(f"{command}_cipher_suites") or {}
            suites = (attempt.get("result") or {}).get("accepted_cipher_suites") or []
            if suites:
                accepted.append(label)
                if label in WEAK_VERSIONS:
                    flag(f"{command}_accepted", WEAK_VERSIONS[label], f"{label} accepted with {len(suites)} cipher suites")
        certinfo = (results.get("certificate_info") or {}).get("result") or {}
        for deployment in certinfo.get("certificate_deployments", []):
            for certificate in deployment.get("received_certificate_chain", []):
                chain.append({"subject": _name(certificate.get("subject")), "issuer": _name(certificate.get("issuer")),
                              "not_after": str(certificate.get("not_valid_after", ""))})
            # sslyze 6 folds the hostname check into path validation; its validation_error says which check failed.
            failed = [item for item in deployment.get("path_validation_results", [])
                      if isinstance(item, dict) and item.get("was_validation_successful") is False]
            if failed:
                stores = ", ".join(str((item.get("trust_store") or {}).get("name", "unnamed")) for item in failed)
                flag("certificate_untrusted", "MEDIUM", f"Certificate chain failed validation against {stores}: "
                     f"{str(failed[0].get('validation_error') or 'no reason given')[:300]}")
        checks = (("heartbleed", "is_vulnerable_to_heartbleed", True, "CRITICAL"),
                  ("openssl_ccs_injection", "is_vulnerable_to_ccs_injection", True, "HIGH"),
                  ("tls_compression", "supports_compression", True, "MEDIUM"),
                  ("session_renegotiation", "is_vulnerable_to_client_renegotiation_dos", True, "LOW"),
                  ("session_renegotiation", "supports_secure_renegotiation", False, "MEDIUM"),
                  ("tls_fallback_scsv", "supports_fallback_scsv", False, "LOW"))
        for command, key, bad, severity in checks:
            result = (results.get(command) or {}).get("result") or {}
            if result.get(key) is bad:
                flag(command, severity, f"{key} is {str(bad).lower()}")
        robot = str(((results.get("robot") or {}).get("result") or {}).get("robot_result", ""))
        if robot.startswith("VULNERABLE"):
            flag("robot", "HIGH", robot)
    summary = {"tls_versions_accepted": sorted(set(accepted)), "certificate_chain": chain[:10], "weaknesses": len(evidence)}
    return {"summary": summary, "evidence": evidence[:MAX_ITEMS]}


def _sslyze_parse(context: PublishContext) -> dict[str, Any]:
    raw = json.loads((context.run_dir / "sslyze.json").read_text(encoding="utf-8"))
    parsed = parse_sslyze(raw)
    summary = parsed["summary"]
    parsed["outcome"] = _rating("sslyze", _address(context.job), summary["tls_versions_accepted"], parsed["evidence"],
                                summary["weaknesses"])
    return parsed


_ENDPOINT = (Field("target", FieldKind.IP, "Target IP"),
             Field("port", FieldKind.PORT, "TCP port", required=False, default="443"))

ADAPTERS = (
    Adapter("testssl", "run",
            fields=(*_ENDPOINT, Field("starttls", FieldKind.CHOICE, "STARTTLS protocol", required=False, choices=STARTTLS),
                    Field("checks", FieldKind.CHOICE, "Checks", required=False, default="full",
                          choices=tuple(TESTSSL_CHECKS)),
                    Field("server_name", FieldKind.SERVER_NAME, "Server name (SNI)", required=False),
                    Field("ca_bundle", FieldKind.NODE_PATH, "Extra CA bundle", required=False, root="ca")),
            network=True, processes=_testssl_processes, binaries=(TESTSSL,), parse=_testssl_parse),
    Adapter("sslyze", "run", fields=_ENDPOINT, network=True, processes=_sslyze_processes,
            binaries=(SSLYZE,), parse=_sslyze_parse),
)
