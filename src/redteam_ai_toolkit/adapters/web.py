"""Catalog entries and adapters for web probing and content checks (httpx, nuclei, ffuf)."""
from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from redteam_ai_toolkit import noise
from redteam_ai_toolkit import scope
from redteam_ai_toolkit.adapters.base import (Adapter, Field, FieldKind, PublishContext, counted, origin_parts, outcome,
                                              severity_level)
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.inventory import Asset, Service
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="httpx",
        category=ToolCategory.WEB,
        risk=ToolRisk.LOW_NOISE,
        summary="Requests one path from an in-scope HTTP origin and records its status, title, length and detected technologies.",
        command_templates=["httpx -u <url> -title -tech-detect -status-code -json -o <output.jsonl>"],
        prerequisites=["In-scope URL or approved host list"],
        evidence_outputs=["HTTP status", "Page title", "Detected technologies", "TLS metadata"],
        safety_notes=["Use probing for inventory; do not enable aggressive modules without review."],
        actions=("run",),
    ),
    ToolDefinition(
        name="nuclei",
        category=ToolCategory.WEB,
        risk=ToolRisk.NOISY,
        summary="Runs the node's pinned nuclei templates against one in-scope HTTP origin and records each match by severity.",
        command_templates=["nuclei -u <url> -severity low,medium,high,critical"],
        prerequisites=["Approved templates", "In-scope URL"],
        evidence_outputs=["Template matches", "Request metadata", "Severity tags"],
        safety_notes=["Review template behavior before use."],
        actions=("run", "import"),
    ),
    ToolDefinition(
        name="ffuf",
        category=ToolCategory.WEB,
        risk=ToolRisk.NOISY,
        summary="Requests each word of a node-side SecLists wordlist as a path on one in-scope HTTP origin and records the paths that answer.",
        command_templates=["ffuf -u <url>/FUZZ -w <wordlist> -rate 50"],
        prerequisites=["In-scope URL", "Approved wordlist", "Rate limit"],
        evidence_outputs=["Discovered paths", "Status codes", "Response sizes"],
        safety_notes=["Throttle requests and avoid sensitive third-party endpoints."],
        actions=("run", "import"),
    ),
)

# The provisioner installs pinned data here (packaging/node/tools/*.toml); runs may read nothing outside it.
DATA_ROOT = "/opt/redteam/data"
NUCLEI_TEMPLATES = f"{DATA_ROOT}/nuclei-templates"
DEFAULT_TEMPLATES = (f"{NUCLEI_TEMPLATES}/http/technologies", f"{NUCLEI_TEMPLATES}/http/misconfiguration")
LIGHT_TEMPLATES = (*DEFAULT_TEMPLATES, f"{NUCLEI_TEMPLATES}/http/exposures")
# Tags of templates the light profile never runs, whatever folder they sit in.
UNSAFE_TAGS = ("cve", "exploit", "rce", "sqli", "xss", "lfi", "rfi", "ssrf", "xxe", "ssti", "injection", "traversal",
               "intrusive", "dos", "fuzz", "fuzzing", "brute-force", "bruteforce", "default-login", "auth-bypass", "kev")
NUCLEI_PROFILES = ("default", "light")
# A run's time limit: the default, and the most a run may be given.
NUCLEI_SECONDS, NUCLEI_MAX_SECONDS = 900, 3600
SECLISTS = f"{DATA_ROOT}/seclists"
DEFAULT_WORDLIST = f"{SECLISTS}/Discovery/Web-Content/common.txt"
SEVERITIES = ("info", "low", "medium", "high", "critical")
HTTPX_PATHS = ("/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/favicon.ico")
FFUF_EXTENSIONS = (".html", ".php", ".txt", ".js", ".json", ".bak", ".php,.html,.txt", ".html,.js,.json")
FFUF_MATCH_CODES = ("200-299,301,302,307,401,403,405,500", "200-299", "200,204,301,302,307,401,403")
SHOWN = 20

# Version output is read from stdout and stderr; a different program called httpx (Python's) must not match.
HTTPX = Binary("httpx", ("-version",), r"Current Version: v?1\.12\.0")
NUCLEI = Binary("nuclei", ("-version",), r"Nuclei Engine Version: v?3\.11\.1")
FFUF = Binary("ffuf", ("-V",), r"ffuf version: 2\.3\.0")


def _under(path: str, root: str, label: str) -> str:
    candidate = PurePosixPath(path)
    if candidate != PurePosixPath(root) and PurePosixPath(root) not in candidate.parents:
        raise ValueError(f"{label} must be under {root} on the node.")
    return path


def _clean(value: Any, limit: int = 200) -> str:
    # Titles and banners come from the target; keep them printable and short.
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(value))[:limit].strip()


def _lines(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            item = json.loads(line)
            if isinstance(item, dict):
                rows.append(item)
    return rows


def _httpx_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    origin = job["options"]["origin"].rstrip("/")
    path = job["options"].get("path", "/")
    # No redirects, no extra IPs, no DNS features; requests per second, retries and runtime are fixed.
    # -no-fallback-scheme probes only the origin's own scheme (httpx otherwise tries https first);
    # -no-stdin because a node's ssh session gives the tool an open stdin pipe that never ends.
    args = ("-silent", "-no-color", "-disable-update-check", "-no-stdin", "-no-fallback-scheme", "-json", "-o", "httpx.json",
            "-status-code", "-title", "-tech-detect", "-content-length",
            "-timeout", "10", "-retries", "1", "-rate-limit", "10",
            "-u", origin, *(("-path", path) if path != "/" else ()))
    args = noise.tune("httpx", args)
    return (ProcessSpec(args, binary=HTTPX, outputs=(Output("httpx.json", required=False),), timeout=60),)


def _httpx_parse(context: PublishContext) -> dict[str, Any]:
    scheme, address, port = origin_parts(context.options["origin"])
    path = context.options.get("path", "/")
    asset = context.asset_for(address, tags=["httpx"])
    results = []
    for row in _lines(context.run_dir / "httpx.json"):
        tech = row.get("tech") or row.get("technologies") or []
        entry = {"url": _clean(row.get("url", "")), "status_code": row.get("status_code"),
                 "title": _clean(row.get("title", "")), "technologies": [_clean(item, 60) for item in tech][:20],
                 "content_length": row.get("content_length")}
        results.append(entry)
        detail = (f"httpx: status {entry['status_code']}, title '{entry['title']}', "
                  f"{entry['content_length']} bytes, technologies {', '.join(entry['technologies']) or 'none'}.")
        if asset is None:
            context.refuse(1 + (path != "/"))
            continue
        service = next((item for item in asset.services if item.port == port and item.name == scheme), None)
        if service is None:
            asset.services.append(Service(scheme, "tcp", port, ", ".join(entry["technologies"][:5]), detail))
        else:
            context.append(service, "notes", detail)
        if path != "/":
            context.endpoint(asset, path, notes=detail)
    origin = context.options["origin"]
    if results:
        first = results[0]
        rating = outcome("amber", f"{origin}{path if path != '/' else ''} answered with status {first['status_code']}"
                                  + (f", title '{first['title']}'." if first["title"] else "."))
    else:
        rating = outcome("green", f"No HTTP response from {origin}{path if path != '/' else ''}.")
    return {"origin": origin, "responses": len(results), "results": results[:SHOWN], "outcome": rating}


def _nuclei_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    light = options.get("profile") == "light"
    if light:
        # Technology detection (informational) plus the misconfiguration and exposure templates, HTTP only, with
        # every template that exploits, injects, guesses credentials or stresses the service left out.
        templates, severities = LIGHT_TEMPLATES, ",".join(SEVERITIES)
        extra: tuple[str, ...] = ("-pt", "http", "-etags", ",".join(UNSAFE_TAGS))
    else:
        templates = ((_under(options["templates"], NUCLEI_TEMPLATES, "Templates"),) if options.get("templates")
                     else DEFAULT_TEMPLATES)
        severities, extra = ",".join(SEVERITIES[SEVERITIES.index(options.get("severity", "low")):]), ()
    # A server name goes out as SNI and as the Host header; the connection still goes to the origin's IP.
    name = options.get("server_name")
    if name:
        scheme, _, port = origin_parts(options["origin"])
        host = name if port == (443 if scheme == "https" else 80) else f"{name}:{port}"
        extra += ("-sni", name, "-H", f"Host: {host}")
    # No code, headless or DAST templates, no out-of-band service, no template or tool update at run time.
    args = ("-jsonl", "-o", "nuclei.jsonl", "-silent", "-no-color", "-rate-limit", "20", "-c", "5", "-timeout", "10",
            "-retries", "1", "-disable-update-check", "-no-interactsh", "-no-stdin", "-severity", severities, *extra,
            *(item for path in templates for item in ("-t", path)), "-u", options["origin"].rstrip("/"))
    args = noise.tune("nuclei", args)
    return (ProcessSpec(args, binary=NUCLEI, outputs=(Output("nuclei.jsonl", required=False),),
                        timeout=int(options.get("max_seconds", NUCLEI_SECONDS))),)


def publish_nuclei(context: PublishContext, rows: list[dict[str, Any]]) -> dict[str, int]:
    """One note per match, anchored at the host of the URL it matched (else its host or ip field)."""
    added = 0
    for item in rows:
        template = item.get("template-id") or item.get("templateID") or "nuclei-match"
        matched_at = item.get("matched-at") or item.get("matched") or item.get("host", "")
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        severity = info.get("severity", "unknown")
        host = next(filter(None, (scope.host_of(str(value)) for value in (matched_at, item.get("host", ""),
                                                                          item.get("ip", "")) if value)), "")
        if context.note(f"Nuclei {template}", f"Matched {template} at {matched_at} with severity {severity}.",
                        host=host, source="nuclei", tags=["nuclei", str(severity)]) is not None:
            added += 1
    return {"discovery_notes_added": added}


def import_nuclei(context: PublishContext, path: Path) -> dict[str, int]:
    return publish_nuclei(context, _lines(path))


def rate_nuclei_import(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    return nuclei_rating(_lines(path), "in the import")


def _nuclei_matches(rows: list[dict[str, Any]]) -> tuple[dict[str, int], list[dict[str, Any]]]:
    severities: dict[str, int] = {}
    matches = []
    for row in rows:
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        severity = _clean(info.get("severity", "unknown"), 20)
        severities[severity] = severities.get(severity, 0) + 1
        matches.append({"template": _clean(row.get("template-id") or row.get("templateID") or "", 120),
                        "severity": severity, "matched_at": _clean(row.get("matched-at") or row.get("matched") or "", 300)})
    return severities, matches


def nuclei_rating(rows: list[dict[str, Any]], place: str) -> dict[str, str]:
    """The rating of nuclei's matches, for a run ("on <origin>") or an import ("in the import")."""
    severities, matches = _nuclei_matches(rows)
    level = severity_level(severities)
    if not matches:
        return outcome("green", f"No nuclei template matched {place}.")
    if level == "green":
        return outcome("green", f"{counted(len(matches), 'informational match')} {place}.")
    worst = next((name for name in SEVERITIES[::-1] if name in severities), "unknown")
    return outcome(level, f"{counted(len(matches), 'nuclei match')} {place}, the highest {worst}.")


def _nuclei_parse(context: PublishContext) -> dict[str, Any]:
    path = context.run_dir / "nuclei.jsonl"
    rows = _lines(path)
    summary = publish_nuclei(context, rows)
    severities, matches = _nuclei_matches(rows)
    origin = context.options["origin"]
    rating = nuclei_rating(rows, f"on {origin}")
    return {"origin": origin, "templates": context.options.get("templates") or list(DEFAULT_TEMPLATES),
            "matches": len(matches), "by_severity": severities, "matched_templates": matches[:SHOWN],
            "import_summary": summary, "outcome": rating}


def _ffuf_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    wordlist = _under(options.get("wordlist") or DEFAULT_WORDLIST, SECLISTS, "Wordlist")
    # One level only: no recursion, no input commands; total and per-job runtime capped at 300 seconds.
    args = ("-u", f"{options['origin'].rstrip('/')}/FUZZ", "-w", wordlist, "-o", "ffuf.json", "-of", "json",
            "-rate", "50", "-t", "5", "-timeout", "10", "-maxtime", "300", "-maxtime-job", "300", "-s", "-noninteractive",
            "-mc", options.get("match_codes", FFUF_MATCH_CODES[0]),
            *(("-e", options["extensions"]) if options.get("extensions") else ()))
    args = noise.tune("ffuf", args)
    return (ProcessSpec(args, binary=FFUF, outputs=(Output("ffuf.json"),), timeout=330),)


def _ffuf_results(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [item for item in raw.get("results", []) if isinstance(item, dict)] if isinstance(raw, dict) else []


def publish_ffuf(context: PublishContext, results: list[dict[str, Any]], asset: Asset | None) -> dict[str, int]:
    """Each answering URL as a path on `asset`; a URL naming any other host is refused, never turned into a path."""
    if asset is None:
        context.refuse(len(results))
        return {"endpoints_added": 0}
    added = 0
    for result in results:
        notes = f"Imported from FFUF with status {result.get('status', 'unknown')}."
        if context.endpoint(asset, str(result.get("url", "")), notes=notes) is not None:
            added += 1
    return {"endpoints_added": added}


def import_ffuf(context: PublishContext, path: Path, asset_id: str) -> dict[str, int]:
    return publish_ffuf(context, _ffuf_results(path), context.asset_by_id(asset_id))


def rate_ffuf_import(context: PublishContext, path: Path, summary: dict[str, Any]) -> dict[str, str]:
    return ffuf_rating(_ffuf_results(path), "in the import")


def ffuf_rating(results: list[dict[str, Any]], place: str) -> dict[str, str]:
    """amber for any answering path other than a 404, for a run ("on <origin>") or an import ("in the import")."""
    hits = sum(str(item.get("status")) != "404" for item in results)
    return outcome("amber", f"{counted(hits, 'path')} found {place}.") if hits else outcome("green", f"No path found {place}.")


def _ffuf_parse(context: PublishContext) -> dict[str, Any]:
    path = context.run_dir / "ffuf.json"
    _, address, _ = origin_parts(context.options["origin"])
    results = _ffuf_results(path)
    summary = publish_ffuf(context, results, context.asset_for(address, tags=["ffuf"]))
    statuses: dict[str, int] = {}
    for item in results:
        statuses[str(item.get("status"))] = statuses.get(str(item.get("status")), 0) + 1
    shown = [{"url": _clean(item.get("url", ""), 300), "status": item.get("status"), "length": item.get("length")}
             for item in results[:SHOWN]]
    origin = context.options["origin"]
    rating = ffuf_rating(results, f"on {origin}")
    return {"origin": origin, "discovered": len(results), "by_status": statuses,
            "paths": shown, "import_summary": summary, "outcome": rating}


ADAPTERS = (
    Adapter("httpx", "run",
            fields=(Field("origin", FieldKind.ORIGIN, "Origin"),
                    Field("path", FieldKind.CHOICE, "Path to probe", required=False, default="/", choices=HTTPX_PATHS)),
            network=True, processes=_httpx_processes, binaries=(HTTPX,), parse=_httpx_parse),
    Adapter("nuclei", "run",
            fields=(Field("origin", FieldKind.ORIGIN, "Origin"),
                    Field("severity", FieldKind.CHOICE, "Lowest severity to report", required=False, default="low",
                          choices=SEVERITIES),
                    Field("templates", FieldKind.NODE_PATH, "Templates", required=False, root="nuclei-templates"),
                    Field("profile", FieldKind.CHOICE, "Profile", required=False, default="default",
                          choices=NUCLEI_PROFILES),
                    Field("server_name", FieldKind.SERVER_NAME, "Server name (SNI and Host)", required=False),
                    Field("max_seconds", FieldKind.INT, "Time limit in seconds", required=False,
                          default=str(NUCLEI_SECONDS), minimum=60, maximum=NUCLEI_MAX_SECONDS)),
            network=True, processes=_nuclei_processes, binaries=(NUCLEI,), parse=_nuclei_parse),
    Adapter("ffuf", "run",
            fields=(Field("origin", FieldKind.ORIGIN, "Origin"),
                    Field("wordlist", FieldKind.NODE_PATH, "Wordlist", required=False, root="seclists"),
                    Field("extensions", FieldKind.CHOICE, "Extensions to append", required=False, choices=FFUF_EXTENSIONS),
                    Field("match_codes", FieldKind.CHOICE, "Status codes to keep", required=False,
                          default=FFUF_MATCH_CODES[0], choices=FFUF_MATCH_CODES)),
            network=True, processes=_ffuf_processes, binaries=(FFUF,), parse=_ffuf_parse),
)
