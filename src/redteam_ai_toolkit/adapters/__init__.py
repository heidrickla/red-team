"""Tool adapters, registered by module.

Each module in MODULES defines TOOLS (its catalog entries) and ADAPTERS (one per
tool and action). Adding a module is one line here.
"""
from __future__ import annotations

import importlib
from functools import cache
from typing import TYPE_CHECKING

from redteam_ai_toolkit.adapters.base import ACTIONS, Adapter

if TYPE_CHECKING:
    from redteam_ai_toolkit.tools import ToolDefinition

MODULES = (
    "native",
    "nmap",
    "imports",
    "portscan",
    "web",
    "zap",
    "tls",
    "supply_chain",
    "recon",
    "cloud",
    "kubernetes",
    "active_directory",
    "ad_recon",
)

# Task groups, in the console's display order; a tool's group is its defining module's.
GROUPS = (
    ("engagement", "Engagement"),
    ("network", "Network discovery and port scanning"),
    ("web", "Web"),
    ("tls", "TLS"),
    ("supply-chain", "Supply chain and secrets"),
    ("recon", "Recon"),
    ("cloud", "Cloud posture"),
    ("kubernetes", "Kubernetes"),
    ("active-directory", "Active Directory"),
    ("imports", "Imports of saved output"),
)
MODULE_GROUPS = {
    "nmap": "network", "portscan": "network", "imports": "imports", "web": "web", "zap": "web", "tls": "tls",
    "supply_chain": "supply-chain", "recon": "recon", "cloud": "cloud", "kubernetes": "kubernetes",
    "active_directory": "active-directory", "ad_recon": "active-directory",
}
# The native module holds one built-in tool per area, so its tools group by catalog category.
NATIVE_GROUPS = {"network": "network", "web": "web", "crypto": "tls", "evidence": "supply-chain",
                 "reporting": "engagement", "knowledge": "engagement"}


@cache
def _load() -> tuple[tuple[ToolDefinition, ...], dict[tuple[str, str], Adapter], dict[str, str]]:
    tools: dict[str, ToolDefinition] = {}
    adapters: dict[tuple[str, str], Adapter] = {}
    groups: dict[str, str] = {}
    for name in MODULES:
        module = importlib.import_module(f"{__name__}.{name}")
        for tool in module.TOOLS:
            if tool.name in tools:
                raise ValueError(f"Tool {tool.name} is defined twice.")
            if not tool.actions or set(tool.actions) - set(ACTIONS):
                raise ValueError(f"Tool {tool.name} must declare run, import or both.")
            tools[tool.name] = tool
            group = NATIVE_GROUPS.get(tool.category.value) if name == "native" else MODULE_GROUPS.get(name)
            if group is None:
                raise ValueError(f"Tool {tool.name} has no task group; add its module to MODULE_GROUPS.")
            groups[tool.name] = group
        for adapter in module.ADAPTERS:
            key = (adapter.tool, adapter.action)
            if key in adapters:
                raise ValueError(f"Adapter {key} is registered twice.")
            adapters[key] = adapter
    for tool, action in adapters:
        if tool not in tools or action not in tools[tool].actions:
            raise ValueError(f"Adapter ({tool}, {action}) has no matching catalog declaration.")
    return tuple(tools.values()), adapters, groups


def catalog() -> list[ToolDefinition]:
    return list(_load()[0])


def registry() -> dict[tuple[str, str], Adapter]:
    return _load()[1]


def adapter(tool: str, action: str) -> Adapter:
    try:
        return registry()[(tool, action)]
    except KeyError as exc:
        raise ValueError(f"{tool} does not implement {action} in this build.") from exc


def actions_for(tool: str) -> list[str]:
    return [action for action in ACTIONS if (tool, action) in registry()]


def group(tool: str) -> dict[str, str]:
    """The task group a catalog tool is listed under: {"id", "label"}."""
    key = _load()[2].get(tool)
    if key is None:
        raise ValueError(f"Unknown tool {tool}.")
    return {"id": key, "label": dict(GROUPS)[key]}
