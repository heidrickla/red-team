"""Software supply chain scanners (trivy, syft, grype, gitleaks) run on an execution node.

Each run takes exactly one of an image already present on the node, an in-scope node path,
or (where the tool can read it) a console file snapshot. Vulnerability databases are
pre-pulled by the node provisioner, so no run updates a database or fetches an image.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from redteam_ai_toolkit.adapters.base import Adapter, Field, FieldKind, PublishContext, counted, outcome, severity_level
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="trivy",
        category=ToolCategory.VULNERABILITY,
        risk=ToolRisk.LOW_NOISE,
        summary="Scans an image already on the node, a node path or an SBOM file for known vulnerabilities, misconfigurations and secrets.",
        command_templates=["trivy fs --format json --output <output.json> <path>"],
        prerequisites=["Authorized image, filesystem, or SBOM", "Image present on the node"],
        evidence_outputs=["Vulnerability list", "Package metadata", "Misconfiguration findings"],
        safety_notes=["Prefer offline/local artifacts when possible; separate scanner findings from validated impact."],
        actions=("run",),
    ),
    ToolDefinition(
        name="syft",
        category=ToolCategory.VULNERABILITY,
        risk=ToolRisk.PASSIVE,
        summary="Lists the packages in an image already on the node or under a node path as a software bill of materials.",
        command_templates=["syft <image-or-path> -o json=<output.json>"],
        prerequisites=["Authorized image or filesystem", "Image present on the node"],
        evidence_outputs=["SBOM", "Package inventory", "Version metadata"],
        safety_notes=["SBOM output may contain sensitive package names or paths; store as evidence."],
        actions=("run",),
    ),
    ToolDefinition(
        name="grype",
        category=ToolCategory.VULNERABILITY,
        risk=ToolRisk.PASSIVE,
        summary="Matches an image already on the node, a node path or an SBOM file against the node's pre-pulled vulnerability database.",
        command_templates=["grype sbom:<sbom.json> -o json --file <output.json>"],
        prerequisites=["Approved image, filesystem, or SBOM", "Image present on the node"],
        evidence_outputs=["Vulnerability matches", "Affected packages", "Fix versions"],
        safety_notes=["Use as prioritization input; confirm exposed/affected paths before impact claims."],
        actions=("run",),
    ),
    ToolDefinition(
        name="gitleaks",
        category=ToolCategory.EVIDENCE,
        risk=ToolRisk.PASSIVE,
        summary="Scans a node path or a staged file for committed secrets and keeps only each one's rule and location.",
        command_templates=["gitleaks detect --source <path> --report-format json --report-path <output.json>"],
        prerequisites=["Authorized directory or config export"],
        evidence_outputs=["Secret-like findings", "File paths", "Rule IDs"],
        safety_notes=["Secret values are removed from every output before it is stored; only rule IDs and locations remain."],
        actions=("run",),
    ),
)

TRIVY = Binary("trivy", ("--version",), r"Version:\s*0\.76\.2")
SYFT = Binary("syft", ("version",), r"Version:\s*1\.57\.0")
GRYPE = Binary("grype", ("version",), r"Version:\s*0\.121\.2")
GITLEAKS = Binary("gitleaks", ("version",), r"(?m)^v?8\.30\.1\s*$")

IMAGE = Field("image", FieldKind.IMAGE, "Image already on the node", required=False)
PATH = Field("path", FieldKind.NODE_PATH, "Path on the node", required=False)
SBOM = Field("file", FieldKind.LOCAL_FILE, "SBOM file", required=False, snapshot="input.json")
STAGED = Field("file", FieldKind.LOCAL_FILE, "File to scan", required=False, snapshot="input.dat")
# grype also grades Negligible (947 of 2070 matches on the ZAP image), which must not read as Unknown.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN")
LISTED = 100
# Image reports carry every package and advisory text: trivy wrote 18 MB for the 3.75 GB ZAP image, over the 8 MiB default.
REPORT_CAP = 64 * 1024 * 1024
# Scanning an image docker-saves it to a temporary tarball first; the ZAP image's needed more than the default file limit.
IMAGE_SCRATCH = 16 * 1024 * 1024 * 1024


def _choice(job: dict[str, Any]) -> tuple[str, str]:
    """The one input supplied, as (field name, value)."""
    options = job["options"]
    supplied = [name for name in ("image", "path", "file") if name in options]
    if len(supplied) != 1:
        raise ValueError("Give exactly one of an image, a node path or a file.")
    return supplied[0], options[supplied[0]]


def _load(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path.name} is not valid JSON.") from exc


def _severity(value: Any) -> str:
    text = str(value or "UNKNOWN").upper()
    return text if text in SEVERITIES else "UNKNOWN"


def _ranked(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda row: SEVERITIES.index(row["severity"]))[:LISTED]


def _target(context: PublishContext) -> dict[str, str]:
    name, value = _choice(context.job)
    return {"kind": name, "value": value}


def _vulnerability_rating(found: list[str], noun: str, where: str, none: str) -> dict[str, str]:
    """Rated by the most severe of the found severities; Negligible alone is green."""
    if not found:
        return outcome("green", f"{none} in {where}.")
    worst = next(name for name in SEVERITIES if name in found)
    return outcome(severity_level(found), f"{counted(len(found), noun)} in {where}, the highest {worst.lower()}.")


def _trivy_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    name, value = _choice(job)
    common = ("--format", "json", "--output", "trivy.json", "--timeout", "10m", "--skip-db-update",
              "--skip-java-db-update")
    if name == "image":
        args = ("image", "--image-src", "docker", "--scanners", "vuln,misconfig,secret", "--skip-check-update",
                *common, value)
    elif name == "path":
        args = ("fs", "--scanners", "vuln,misconfig,secret", "--skip-check-update", *common, value)
    else:
        args = ("sbom", "--scanners", "vuln", "--offline-scan", *common, "input.json")
    return (ProcessSpec(args, binary=TRIVY, outputs=(Output("trivy.json", cap=REPORT_CAP),), timeout=660,
                        scratch_limit=IMAGE_SCRATCH if name == "image" else 0),)


def _trivy_scrub(run_dir: Path) -> None:
    path = run_dir / "trivy.json"
    if not path.is_file():
        return
    report = _load(path)
    keep = ("RuleID", "Category", "Severity", "Title", "StartLine", "EndLine")
    for result in report.get("Results") or []:
        result["Secrets"] = [{key: item[key] for key in keep if key in item} for item in result.get("Secrets") or []]
        if not result["Secrets"]:
            del result["Secrets"]
    path.write_text(json.dumps(report), encoding="utf-8")


def _trivy_parse(context: PublishContext) -> dict[str, Any]:
    results = _load(context.run_dir / "trivy.json").get("Results") or []
    vulns: list[dict[str, Any]] = []
    misconfigs: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    for result in results:
        target = result.get("Target", "")
        for item in result.get("Vulnerabilities") or []:
            vulns.append({"cve": item.get("VulnerabilityID", ""), "package": item.get("PkgName", ""),
                          "installed": item.get("InstalledVersion", ""), "fixed": item.get("FixedVersion", ""),
                          "severity": _severity(item.get("Severity")), "target": target})
        for item in result.get("Misconfigurations") or []:
            misconfigs.append({"id": item.get("ID", ""), "title": item.get("Title", ""),
                               "severity": _severity(item.get("Severity")), "target": target})
        for item in result.get("Secrets") or []:
            secrets.append({"rule": item.get("RuleID", ""), "severity": _severity(item.get("Severity")),
                            "target": target, "line": item.get("StartLine", 0)})
    scan = _target(context)
    if secrets:
        rating = outcome("red", f"{counted(len(secrets), 'secret')} found in {scan['value']}.")
    elif not results:
        rating = outcome("grey", f"trivy found nothing it could scan in {scan['value']}.")
    else:
        rating = _vulnerability_rating([row["severity"] for row in vulns + misconfigs], "finding", scan["value"],
                                       "No known vulnerability, misconfiguration or secret")
    return {"scan": scan,
            "summary": {"vulnerabilities": dict(Counter(row["severity"] for row in vulns)),
                        "misconfigurations": dict(Counter(row["severity"] for row in misconfigs)),
                        "secrets": len(secrets), "targets_scanned": len(results)},
            "vulnerabilities": _ranked(vulns), "misconfigurations": _ranked(misconfigs), "secrets": secrets[:LISTED],
            "outcome": rating}


def _syft_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    name, value = _choice(job)
    if name == "file":
        raise ValueError("syft scans an image or a node path.")
    source = f"docker:{value}" if name == "image" else f"dir:{value}"
    # No -q: it also silences the error that says why a scan failed, leaving an empty stderr.txt.
    return (ProcessSpec((source, "-o", "json=syft.json"), binary=SYFT, outputs=(Output("syft.json", cap=REPORT_CAP),),
                        timeout=300, env=(("SYFT_CHECK_FOR_APP_UPDATE", "false"),),
                        scratch_limit=IMAGE_SCRATCH if name == "image" else 0),)


def _syft_parse(context: PublishContext) -> dict[str, Any]:
    artifacts = _load(context.run_dir / "syft.json").get("artifacts") or []
    ecosystems = Counter(str(item.get("type") or "unknown") for item in artifacts)
    scan = _target(context)
    # An SBOM lists packages and rates nothing, so the run is never green, amber or red.
    rating = outcome("grey", f"{counted(len(artifacts), 'package')} inventoried in {scan['value']}; an inventory is not rated.")
    return {"scan": scan, "outcome": rating,
            "inventory": {"package_count": len(artifacts), "ecosystems": dict(sorted(ecosystems.items())),
                          "packages": [{"name": item.get("name", ""), "version": item.get("version", ""),
                                        "type": item.get("type", "")} for item in artifacts[:LISTED]]}}


def _grype_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    name, value = _choice(job)
    source = {"image": f"docker:{value}", "path": f"dir:{value}", "file": "sbom:input.json"}[name]
    # The database is pre-pulled; a run never updates it or checks for a new grype.
    env = (("GRYPE_DB_AUTO_UPDATE", "false"), ("GRYPE_CHECK_FOR_APP_UPDATE", "false"))
    return (ProcessSpec((source, "-o", "json", "--file", "grype.json"), binary=GRYPE,
                        outputs=(Output("grype.json", cap=REPORT_CAP),), timeout=300, env=env,
                        scratch_limit=IMAGE_SCRATCH if name == "image" else 0),)


def _grype_parse(context: PublishContext) -> dict[str, Any]:
    matches = _load(context.run_dir / "grype.json").get("matches") or []
    rows = []
    for item in matches:
        vulnerability, artifact = item.get("vulnerability") or {}, item.get("artifact") or {}
        rows.append({"cve": vulnerability.get("id", ""), "severity": _severity(vulnerability.get("severity")),
                     "package": artifact.get("name", ""), "installed": artifact.get("version", ""),
                     "fixed": list((vulnerability.get("fix") or {}).get("versions") or [])})
    scan = _target(context)
    return {"scan": scan,
            "summary": {"matches": len(rows), "by_severity": dict(Counter(row["severity"] for row in rows))},
            "matches": _ranked(rows),
            "outcome": _vulnerability_rating([row["severity"] for row in rows], "vulnerability match", scan["value"],
                                                  "No known vulnerability")}


def _gitleaks_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    name, value = _choice(job)
    if name == "image":
        raise ValueError("gitleaks scans a node path or a file.")
    source = value if name == "path" else "input.dat"
    # `dir` reads plain files (8.30 hides the old `detect --no-git`). No --config: rules come from the built-in set,
    # never from the console. --redact masks secrets in its logs and report; the scrub below removes what remains.
    args = ("dir", "--report-format", "json", "--report-path", "gitleaks.json", "--no-banner", "--exit-code", "0",
            "--redact", source)
    return (ProcessSpec(args, binary=GITLEAKS, outputs=(Output("gitleaks.json"),), timeout=300),)


def _gitleaks_scrub(run_dir: Path) -> None:
    path = run_dir / "gitleaks.json"
    if not path.is_file():
        return
    findings = _load(path)
    if not isinstance(findings, list):
        raise ValueError("gitleaks.json is not a findings list.")
    keep = ("RuleID", "Description", "File", "SymlinkFile", "StartLine", "EndLine", "StartColumn", "EndColumn",
            "Fingerprint", "Tags")
    # Secret, Match and the full source Line are values that must not survive; everything kept is a location.
    values = {str(item[key]) for item in findings for key in ("Secret", "Match", "Line") if item.get(key)}
    cleaned = [{**{key: item[key] for key in keep if key in item}, "Secret": "REDACTED", "Match": "REDACTED"}
               for item in findings]
    path.write_text(json.dumps(cleaned), encoding="utf-8")
    for name in ("stdout.txt", "stderr.txt"):
        stream = run_dir / name
        if stream.is_file():
            text = stream.read_text(encoding="utf-8", errors="replace")
            for value in sorted(values, key=len, reverse=True):
                text = text.replace(value, "REDACTED")
            stream.write_text(text, encoding="utf-8")


def _gitleaks_parse(context: PublishContext) -> dict[str, Any]:
    findings = _load(context.run_dir / "gitleaks.json")
    rows = [{"rule": item.get("RuleID", ""), "file": item.get("File", ""), "line": item.get("StartLine", 0),
             "fingerprint": item.get("Fingerprint", "")} for item in findings]
    scan = _target(context)
    rating = (outcome("red", f"{counted(len(rows), 'leaked secret')} found in {scan['value']}.") if rows
              else outcome("green", f"No leaked secret in {scan['value']}."))
    return {"scan": scan,
            "summary": {"findings": len(rows), "rules": dict(Counter(row["rule"] for row in rows))},
            "findings": rows[:LISTED], "outcome": rating}


def _run(tool: str, fields: tuple[Field, ...], processes: Callable[[dict[str, Any]], tuple[ProcessSpec, ...]],
         binary: Binary, parse: Callable[[PublishContext], dict[str, Any]],
         scrub: Callable[[Path], None] | None = None) -> Adapter:
    return Adapter(tool, "run", fields=fields, network=False, processes=processes, binaries=(binary,),
                   parse=parse, scrub=scrub)


ADAPTERS: tuple[Adapter, ...] = (
    _run("trivy", (IMAGE, PATH, SBOM), _trivy_processes, TRIVY, _trivy_parse, _trivy_scrub),
    _run("syft", (IMAGE, PATH), _syft_processes, SYFT, _syft_parse),
    _run("grype", (IMAGE, PATH, SBOM), _grype_processes, GRYPE, _grype_parse),
    _run("gitleaks", (PATH, STAGED), _gitleaks_processes, GITLEAKS, _gitleaks_parse, _gitleaks_scrub),
)
