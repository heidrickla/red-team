"""The chained Active Directory reconnaissance: DNS SRV, then the rootDSE and SMB posture of each domain controller.

Every step is an ordinary tool run through :class:`LiveTools`, so each one passes the gates a hand-started run
passes (scope, blocklist, the tool and network switches, deny rules, Stop). The addresses a DNS answer names are
not trusted: one outside the scope is recorded as skipped and never contacted. The chain reads only; it sends no
credential and attempts no enumeration beyond the three tools' fixed requests.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from redteam_ai_toolkit.live_tools import LiveTools, ToolInterrupted

MAX_CONTROLLERS = 8
MAX_ADDRESSES = 2


def _step(tools: LiveTools, tool: str, node_id: str = "", **options: Any) -> dict[str, Any]:
    """Run one tool; a refused or failed step is returned as a record, never raised, except Stop."""
    try:
        job = tools.prepare(tool, node_id=node_id, **options)
        done = tools.start(job["id"], background=False)
    except ToolInterrupted:
        raise
    except (PermissionError, ValueError) as exc:
        return {"tool": tool, "status": "refused", "reason": str(exc), "options": options}
    return {"tool": tool, "status": done.get("status", ""), "job_id": job["id"], "options": options,
            "result": done.get("result") or {}, "error": done.get("error", "")}


def run(workspace: Path, dns_server: str, domain: str, *, node_id: str = "", posture: bool = True,
        dns_port: int = 53) -> dict[str, Any]:
    """Discover the domain's controllers through ``dns_server`` and read each one. Returns every step and a summary."""
    tools = LiveTools(workspace)
    steps: list[dict[str, Any]] = []
    first = _step(tools, "ad-dns-srv", target=dns_server, domain=domain, port=str(dns_port))
    steps.append(first)
    controllers: dict[str, list[str]] = (first.get("result") or {}).get("controllers", {})
    contacted: list[dict[str, Any]] = []
    for name, addresses in list(controllers.items())[:MAX_CONTROLLERS]:
        for address in addresses[:MAX_ADDRESSES]:
            entry: dict[str, Any] = {"controller": name, "address": address}
            ldap = _step(tools, "ad-ldap-rootdse", target=address)
            steps.append(ldap)
            entry["rootdse"] = ldap["status"] if ldap["status"] == "refused" else (ldap.get("result") or {}).get("outcome")
            if posture:
                smb = _step(tools, "ad-smb-posture", node_id=node_id, target=address)
                steps.append(smb)
                entry["posture"] = smb["status"] if smb["status"] == "refused" else (smb.get("result") or {}).get("outcome")
            contacted.append(entry)
    refused = [item for item in steps if item["status"] == "refused"]
    summary = {
        "domain": domain, "dns_server": dns_server, "controllers": controllers, "read": contacted,
        "steps": len(steps), "refused": [{"tool": item["tool"], "target": item["options"].get("target", ""),
                                          "reason": item["reason"]} for item in refused],
        "naming_contexts": sorted({value for item in steps if item["tool"] == "ad-ldap-rootdse"
                                   for value in (item.get("result") or {}).get("attributes", {}).get("defaultNamingContext", [])}),
    }
    return {"summary": summary, "steps": steps}
