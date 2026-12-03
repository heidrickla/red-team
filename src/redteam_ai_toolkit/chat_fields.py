"""Conservative, literal chat-to-form drafts. No configuration or tool side effects.

Only operator text is inspected, never model output. The field names below are a
closed UI schema, not selectors supplied by a model. Unsupported/ambiguous input
stays in chat for clarification; it is not silently converted into a setting.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit


# Tool inputs carry the adapter Field names the task form uses; other drafts are "<card>.<field>"
# for the workflow-save card that takes them, plus the evidence and finding draft lines.
FIELD_IDS = frozenset({
    "tool", "target", "ports", "port", "path",
    "scope.objective", "scope.target", "ollama.url", "ollama.name", "logging.url", "evidence", "finding",
})
TOOL_NAMES = ("tcp-connect", "http-inspect", "tls-inspect", "file-hash", "nmap")
_NEGATED = re.compile(r"\b(?:not|never|exclude|except|avoid|blacklist|blocklist|don't|do not|instead of)\b", re.I)
_UNCERTAIN = re.compile(r"\b(?:maybe|perhaps|either|or|example|hypothetical)\b", re.I)
_URL = re.compile(r"https?://[^\s<>\"`]+", re.I)
_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<!\w)(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9:.]*")


def _url(value: str, *, origin_only: bool = False) -> str | None:
    value = value.rstrip(".,;)")
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or
                parsed.username is not None or parsed.password is not None or
                parsed.query or parsed.fragment or "\\" in value or
                any(ord(char) < 33 for char in value)):
            return None
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return None
        if origin_only:
            ipaddress.ip_address(parsed.hostname)
            if parsed.path not in {"", "/"}:
                return None
        return value
    except ValueError:
        return None


def extract_chat_fields(message: str) -> dict:
    """Return validated UI drafts with literal source snippets, without writes."""
    result: dict = {"updates": [], "notices": []}
    text = message.strip()
    if not text or text.startswith("/") or len(text) > 8000:
        return result
    # Pasted reports, quotes and code are not operator instructions to a form.
    text = re.sub(r"```[\s\S]*?(?:```|$)", "", text)
    candidates: dict[str, dict[str, str]] = {}

    def notice(value: str) -> None:
        if value not in result["notices"]:
            result["notices"].append(value)

    def add(field: str, value: str, source: str) -> None:
        if field in FIELD_IDS and value and len(value) <= 2000:
            candidates.setdefault(field, {})[value] = source[:240]

    for line in text.splitlines():
        if line.lstrip().startswith((">", '"', "'")) or re.match(r"\s*(?:log|report|scan) output\s*:", line, re.I):
            continue
        # Semicolons and newlines separate explicit facts; decimal IPs stay intact.
        for clause in re.split(r";|(?<=[.!?])\s+(?=[A-Z])", line):
            clause = clause.strip()
            confidence_text = _URL.sub("", clause)
            literal = re.match(r"(?:(?:draft\s+)?(?:evidence|finding)|file|(?:input |import )?path|ollama(?: server)? name)\s*(?::|=|is\b)\s*(?P<value>.+)", clause, re.I)
            if literal:
                confidence_text = clause[:literal.start("value")]
            if not clause or _NEGATED.search(confidence_text):
                continue
            if _UNCERTAIN.search(confidence_text):
                if re.search(r"\b(?:target|ports?|ollama|log server|tool)\b", clause, re.I):
                    notice("An uncertain or alternative value was left unfilled. State one value for that field.")
                continue

            goal = re.match(r"(?:(?:my|our|the)\s+)?(?:objective|goal)\s*(?::|=|is\b)\s*(.+)", clause, re.I)
            if not goal:
                goal = re.match(r"(?:I want to|we want to|I'd like to|we need to)\s+(.+)", clause, re.I)
            if not goal and re.match(r"(?:validate|review|assess|inspect)\s+", clause, re.I):
                goal = re.match(r"(.+)", clause)
            if goal:
                value = goal.group(1).strip().rstrip(".")
                add("scope.objective", value, clause)

            evidence = re.match(r"(?:draft\s+)?evidence\s*:\s*(.+)", clause, re.I)
            finding = re.match(r"(?:draft\s+)?finding\s*:\s*(.+)", clause, re.I)
            if evidence or finding:
                value = (evidence or finding).group(1)
                parts = [part.strip() for part in value.split("|")]
                if evidence and len(parts) in {3, 4} and all(parts[:3]):
                    add("evidence", " | ".join(parts), clause)
                elif (finding and len(parts) == 3 and parts[0] and
                      parts[1].title() in {"Info", "Low", "Medium", "High", "Critical"} and
                      re.fullmatch(r"EVD-\d+(?:\s*,\s*EVD-\d+)*", parts[2])):
                    parts[1] = parts[1].title()
                    add("finding", " | ".join(parts), clause)
                else:
                    notice("For an evidence draft use Evidence: title | source | content; for a finding use Finding: title | severity | EVD-0001.")
                continue  # Observation text must not also become a target/tool input.

            is_ollama = bool(re.search(r"\bollama\b", clause, re.I))
            is_logging = bool(re.search(r"\b(?:log(?:ging)? server|logging (?:url|endpoint)|log url)\b", clause, re.I))
            urls = _URL.findall(clause)
            if is_ollama or is_logging:
                for raw in urls:
                    value = _url(raw, origin_only=False)
                    if value:
                        add("ollama.url" if is_ollama else "logging.url", value, clause)
                    else:
                        notice("Server URLs need HTTP(S), a valid port, and no credentials, query string, or fragment.")
                name = re.search(r"\bollama(?: server)?\s+(?:name\s*(?::|=|is)|named|called)\s+([\w .-]{1,80})$", clause, re.I)
                if name:
                    add("ollama.name", name.group(1).strip(), clause)
                continue  # An inference/log server is not an engagement target.

            path = re.search(r"\b(?:file|(?:input |import )?path)\s*(?::|=|is\b)\s*(.+)$", clause, re.I)
            if path:
                value = path.group(1).strip().strip('"').strip("'")
                if (re.match(r"^(?:[A-Za-z]:[\\/]|/)", value) and not any(ord(c) < 32 for c in value)):
                    add("path", value, clause)
                else:
                    notice("Use an absolute local file path for the tool input draft.")
                continue

            for tool in TOOL_NAMES:
                if re.search(r"(?<![\w-])" + re.escape(tool) + r"(?![\w-])", clause, re.I):
                    add("tool", tool, clause)

            # A bare IP/URL or a target/check request is sufficient; casual mentions
            # elsewhere (especially evidence/configuration) are deliberately ignored.
            target_context = bool(re.search(r"\b(?:target|inspect|check|validate|test|scan|host)\b", clause, re.I))
            try:
                bare_ip = str(ipaddress.ip_address(clause))
            except ValueError:
                bare_ip = ""
            if target_context or bare_ip or _URL.fullmatch(clause):
                for raw in urls:
                    value = _url(raw, origin_only=True)
                    if value:
                        add("target", value, clause)
                        add("scope.target", str(ipaddress.ip_address(urlsplit(value).hostname)), clause)
                    else:
                        notice("HTTP tool targets require a single IP-based origin, without a path, credentials, query, or fragment.")
                without_urls = _URL.sub("", clause)
                for raw in ([bare_ip] if bare_ip else _IP.findall(without_urls)):
                    try:
                        value = str(ipaddress.ip_address(raw.rstrip(".")))
                    except ValueError:
                        notice("An invalid target IP was left unfilled.")
                        continue
                    add("scope.target", value, clause)
                    add("target", value, clause)

            ports = re.search(r"\bports?\s*(?::|=|are\b|is\b)?\s*([\d][\d,\s-]*(?:and\s+\d+)?)", clause, re.I)
            if ports:
                raw = ports.group(1).strip()
                values = re.split(r"\s*(?:,|\band\b|\s)\s*", raw)
                values = [value for value in values if value]
                tail = clause[ports.end():]
                partial = (raw.endswith(",") or bool(tail and not ports.group(1)[-1].isspace() and re.match(r"[.\w/-]", tail))
                           or bool(re.match(r"and\b", tail)))
                if values and not partial and len(values) <= 32 and all(value.isdecimal() and 1 <= int(value) <= 65535 for value in values):
                    value = ",".join(dict.fromkeys(str(int(item)) for item in values))
                    add("ports", value, clause)
                    if len(set(values)) == 1 and re.search(r"\btls(?:-inspect)?\b", text, re.I):
                        add("port", value, clause)
                else:
                    notice("Ports must be 1–65535: list at most 32 individual ports, not a range.")

    # IP plus matching HTTP origin describes one target, not conflicting targets.
    targets = candidates.get("target", {})
    origins = [value for value in targets if value.startswith(("http://", "https://"))]
    if len(origins) == 1:
        targets.pop(urlsplit(origins[0]).hostname, None)
    ambiguous_target = len(candidates.get("scope.target", {})) > 1
    for field, values in candidates.items():
        if len(values) > 1 or (ambiguous_target and field == "target"):
            notice("Multiple values for " + field + "; choose one in chat or fill it manually.")
        else:
            value, source = next(iter(values.items()))
            result["updates"].append({"field": field, "value": value, "source": source})
    return result
