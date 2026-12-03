"""BloodHound: a BloodHound CE collection from Linux with bloodhound-ce-python, and import of saved JSON.

The collector authenticates only with a Kerberos ticket cache that stays on the node; no password or
hash is ever an input, so none can reach a job, an argv, an output or the result.
"""
from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.adapters.base import Adapter, Field, FieldKind, PublishContext, outcome
from redteam_ai_toolkit.adapters.imports import publish_bloodhound
from redteam_ai_toolkit.executors import STREAMS, Binary, Output, ProcessSpec
from redteam_ai_toolkit.scope import Target, TargetKind
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="bloodhound",
        category=ToolCategory.ACTIVE_DIRECTORY,
        risk=ToolRisk.INTRUSIVE,
        summary="Collects users, groups, computers and domains from one in-scope domain controller (DCOnly) with the node's Kerberos ticket.",
        command_templates=[],
        prerequisites=["Explicit AD assessment authorization", "Approved collection method"],
        evidence_outputs=["Attack path graphs", "Privilege relationships"],
        safety_notes=["Collection can be sensitive; handle data as confidential.",
                      "Runs collect DCOnly; wider methods reach every domain computer and wait for a scoped computer file."],
        actions=("run", "import"),
    ),
)

# bloodhound-ce-python has no --version flag; its -h description names the CE collector, which the
# legacy bloodhound-python ("ingestor for BloodHound") does not.
COLLECTOR = Binary("bloodhound-ce-python", ("-h",), r"ingestor\s+for\s+BloodHound\s+Community\s+Edition")
FIND = Binary("find", ("--version",), r"find \(GNU findutils\) \d")
CREDS = "/opt/redteam/creds"
PREFIX = "rt"
ZIP = "bloodhound.zip"
ZIP_CAP = 32 * 1024 * 1024
UNPACKED_CAP = 64 * 1024 * 1024
KINDS = ("users", "groups", "computers", "domains", "gpos", "ous", "containers")
# DCOnly talks only to the DC; the other methods reach domain computers no scope check has seen.
COLLECTION = "DCOnly"
AUTH = ("kerberos-ccache",)
SESSION_KEYS = ("Sessions", "PrivilegedSessions", "RegistrySessions")
# FieldKind.ACCOUNT refuses credential forms; sAMAccountName is also at most 20 characters, '$' included.
ACCOUNT_RE = re.compile(r"(?=.{1,20}\Z)[A-Za-z0-9][A-Za-z0-9._-]*\$?")
COLLECTED_RE = re.compile(rf"{PREFIX}_\d{{14}}_({'|'.join(KINDS)})\.json")
SCRUBBED_RE = re.compile(rf"({'|'.join(KINDS)})\.json")
STREAM_SECRET_RE = re.compile(
    rb"(?i)\b((?:password|passwd|unicodepwd|userpassword|unixpassword|sfupassword|aeskey|hashes)\"?\s*[:=]\s*\"?)"
    rb"[^\s\",}]+|[A-Za-z0-9+/]{120,}={0,2}"
)


def _processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    if not ACCOUNT_RE.fullmatch(options["username"]):
        raise ValueError("Username must be a bare account name of at most 20 characters; credentials stay on the node.")
    domain = options["domain"]
    # The scoped DC is the only nameserver, over TCP; -dc is not passed because the collector refuses an IP there.
    collect = ("-c", COLLECTION, "-d", domain, "-u", options["username"], "-k", "-no-pass",
               "--auth-method", "kerberos", "-ns", options["dc"], "--dns-tcp", "--dns-timeout", "3", "-w", "5",
               "--zip", "-op", PREFIX)
    # The collector stamps the zip name with the time; find gives it the fixed name the output contract needs.
    rename = (".", "-maxdepth", "1", "-type", "f", "-name", f"{PREFIX}_*_bloodhound.zip",
              "-exec", "mv", "-f", "--", "{}", ZIP, ";")
    return (
        ProcessSpec(collect, binary=COLLECTOR, timeout=1800, env=(("KRB5CCNAME", f"{CREDS}/{domain}.ccache"),)),
        ProcessSpec(rename, binary=FIND, outputs=(Output(ZIP, cap=ZIP_CAP),), timeout=30),
    )


def _redact(document: Any) -> int:
    """Null the AD password attributes (userPassword, unixUserPassword, unicodePwd) the collector copies verbatim."""
    redacted = 0
    for item in document.get("data", []) if isinstance(document, dict) else []:
        properties = item.get("Properties") if isinstance(item, dict) else None
        if not isinstance(properties, dict):
            continue
        for key, value in properties.items():
            if "password" in key.casefold() and isinstance(value, str) and value:
                properties[key] = None
                redacted += 1
    return redacted


def _documents(path: Path, pattern: re.Pattern[str]) -> dict[str, Any]:
    """The collection JSON in a zip by kind; other members are ignored, and sizes are bounded before reading."""
    found: dict[str, Any] = {}
    total = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            match = pattern.fullmatch(info.filename)
            if match is None or info.is_dir():
                continue
            total += info.file_size
            if match[1] in found or total > UNPACKED_CAP:
                raise ValueError(f"{ZIP} holds duplicate or oversized collection files.")
            found[match[1]] = json.loads(archive.read(info))
    return found


def _scrub(run_dir: Path) -> None:
    path = run_dir / ZIP
    if path.is_file():
        documents = _documents(path, COLLECTED_RE)
        for document in documents.values():
            _redact(document)
        staged = run_dir / f"{ZIP}.part"
        with zipfile.ZipFile(staged, "w", zipfile.ZIP_DEFLATED) as archive:
            for kind, document in documents.items():
                archive.writestr(f"{kind}.json", json.dumps(document, ensure_ascii=False))
        staged.replace(path)
    for name in STREAMS:
        stream = run_dir / name
        if stream.is_file():
            data = stream.read_bytes()
            cleaned = STREAM_SECRET_RE.sub(lambda match: (match[1] or b"") + b"[redacted]", data)
            if cleaned != data:
                stream.write_bytes(cleaned)


def _count(document: Any) -> int:
    meta = document.get("meta") if isinstance(document, dict) else None
    if isinstance(meta, dict) and isinstance(meta.get("count"), int):
        return meta["count"]
    data = document.get("data") if isinstance(document, dict) else None
    return len(data) if isinstance(data, list) else 0


def _parse(context: PublishContext) -> dict[str, Any]:
    documents = _documents(context.run_dir / ZIP, SCRUBBED_RE)
    if any(_redact(document) for document in documents.values()):
        raise ValueError("Password attributes survived scrubbing; nothing was published.")
    counts: dict[str, int] = {}
    relationships = 0
    domain = Target(TargetKind.AD, context.options["domain"])
    for kind in KINDS:
        if kind not in documents:
            continue
        counts[kind] = _count(documents[kind])
        path = context.add_file(f"bloodhound-{kind}.json")
        path.write_text(json.dumps(documents[kind], ensure_ascii=False), encoding="utf-8")
        relationships += publish_bloodhound(context, path, domain)["relationships_added"]
    computers = documents.get("computers")
    counts["sessions"] = sum(
        len((item.get(key) or {}).get("Results") or [])
        for item in (computers.get("data") or [] if isinstance(computers, dict) else []) if isinstance(item, dict)
        for key in SESSION_KEYS
    )
    options = context.options
    summary = (f"BloodHound CE {COLLECTION} collection of {options['domain']} through {options['dc']}: "
               + ", ".join(f"{counts.get(kind, 0)} {kind}" for kind in ("users", "computers", "groups", "domains", "sessions")))
    # A collection is graph data for BloodHound to analyse; nothing in it is rated here.
    rating = outcome("grey", f"{summary}; a collection is not rated.")
    return {"domain": options["domain"], "dc": options["dc"], "username": options["username"],
            "collection": COLLECTION, "counts": counts, "summary": summary,
            "import_summary": {"relationships_added": relationships}, "outcome": rating}


ADAPTERS = (
    Adapter("bloodhound", "run",
            fields=(Field("domain", FieldKind.AD_DOMAIN, "AD domain"),
                    Field("dc", FieldKind.IP, "Domain controller IP (the collector's only DNS server)"),
                    Field("username", FieldKind.ACCOUNT, "Account name in the node's ticket cache"),
                    Field("auth", FieldKind.CHOICE, "Authentication", required=False, default=AUTH[0], choices=AUTH)),
            network=True, processes=_processes, binaries=(COLLECTOR, FIND), parse=_parse, scrub=_scrub,
            followups=False),
)
