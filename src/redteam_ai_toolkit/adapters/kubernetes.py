"""kube-bench: a CIS benchmark of the Kubernetes node it runs on, and import of a saved JSON report."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.adapters.base import (Adapter, Field, FieldKind, PublishContext, Task, counted, import_adapter,
                                              outcome)
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="kube-bench",
        category=ToolCategory.CLOUD,
        risk=ToolRisk.PASSIVE,
        summary="Checks the Kubernetes node it runs on against the CIS benchmark, reading its configuration only.",
        command_templates=["kube-bench run --targets node --json --outputfile kube-bench.json"],
        prerequisites=["An execution node that is itself a Kubernetes node", "Its node name in scope as k8s-node:<name>"],
        evidence_outputs=["Benchmark pass/fail/warn counts", "Failed check IDs and text"],
        safety_notes=["Read-only benchmark of the node it runs on; do not modify cluster configuration."],
        actions=("run", "import"),
    ),
)
KUBE_BENCH = Binary("kube-bench", ("version",), r"(?m)^v?0\.16\.0\s*$")
TARGETS = ("master", "node", "etcd", "policies", "controlplane")
# Generic CIS versions shipped in the pinned release's cfg directory; distribution variants are left out.
BENCHMARKS = ("cis-1.5", "cis-1.6", "cis-1.7", "cis-1.8", "cis-1.9", "cis-1.10", "cis-1.11", "cis-1.12",
              "cis-1.20", "cis-1.23", "cis-1.24")
MAX_FAILED = 200
# kube-bench 0.16.0 prints this on stderr when it finds neither kubelet nor kubectl, with or without --benchmark.
NOT_A_NODE = "Unable to find the programs kubectl or kubelet"
MAX_TEXT = 300


def _processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    # kube-bench audits the host it runs on, so the named node must be the node executing it.
    if not job.get("node_id") or str(job.get("host", "")).casefold() != options["node"]:
        raise ValueError("kube-bench audits the node it runs on: choose an execution node whose registered "
                         "node name is the Kubernetes node entered here.")
    # The cfg directory comes from the node's kube-bench wrapper; the console passes no config path.
    args = ("run", "--targets", options["targets"], *(("--benchmark", options["benchmark"]) if options.get("benchmark") else ()),
            "--json", "--outputfile", "kube-bench.json", "--noremediations", "--nosummary")
    return (ProcessSpec(args, binary=KUBE_BENCH, outputs=(Output("kube-bench.json"),), timeout=180),)


def _text(value: Any) -> str:
    return " ".join(str(value or "").split())[:MAX_TEXT]


def import_kube_bench_json(engagement: Engagement, path: Path) -> dict[str, Any]:
    """Summarize a kube-bench JSON report; it records no findings and changes nothing in the engagement."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    controls = raw.get("Controls") if isinstance(raw, dict) else raw
    if not isinstance(controls, list) or not controls or not all(isinstance(item, dict) for item in controls):
        raise ValueError(f"{path.name}: not a kube-bench JSON report.")
    counts = {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0}
    groups = checks = 0
    failed: list[dict[str, str]] = []
    summaries = []
    for control in controls:
        own = dict.fromkeys(counts, 0)
        for group in control.get("tests") or []:
            groups += 1
            for result in group.get("results") or []:
                checks += 1
                status = str(result.get("status", "")).upper()
                if status in counts:
                    counts[status] += 1
                    own[status] += 1
                if status == "FAIL":
                    failed.append({"id": _text(result.get("test_number")), "text": _text(result.get("test_desc"))})
        summaries.append({"id": _text(control.get("id")), "text": _text(control.get("text")),
                          "node_type": _text(control.get("node_type")), "pass": own["PASS"], "fail": own["FAIL"],
                          "warn": own["WARN"], "info": own["INFO"]})
    return {
        "benchmark": _text(controls[0].get("version")), "detected_version": _text(controls[0].get("detected_version")),
        "controls": len(controls), "tests": groups, "checks": checks,
        "pass": counts["PASS"], "fail": counts["FAIL"], "warn": counts["WARN"], "info": counts["INFO"],
        "control_summaries": summaries, "failed_checks": failed[:MAX_FAILED],
        "failed_checks_truncated": len(failed) > MAX_FAILED,
    }


def _parse(context: PublishContext) -> dict[str, Any]:
    # Without kubelet or kubectl kube-bench assumes a version and audits files that are absent, so its FAIL rows
    # would describe a host that is not a Kubernetes node; nothing of that run is published.
    stderr = context.run_dir / "stderr.txt"
    if stderr.is_file() and NOT_A_NODE in stderr.read_text(encoding="utf-8", errors="replace"):
        raise ValueError(f"kube-bench found no kubelet or kubectl on {context.options['node']}: it is not a Kubernetes "
                         "node, so the benchmark results were not published.")
    node = context.options["node"]
    summary = import_kube_bench_json(context.engagement, context.run_dir / "kube-bench.json")
    return {"node": node, "targets": context.options["targets"], "import_summary": summary,
            "outcome": _rating(summary, f"on {node}")}


def _rating(summary: dict[str, Any], place: str) -> dict[str, str]:
    if summary["fail"]:
        return outcome("red", f"{counted(summary['fail'], 'failed CIS check')} of {summary['checks']} {place}.")
    if summary["warn"]:
        return outcome("amber", f"{counted(summary['warn'], 'CIS check')} to review by hand {place}, none failed.")
    if summary["checks"]:
        return outcome("green", f"No failed or warned CIS check among {summary['checks']} {place}.")
    return outcome("grey", f"kube-bench ran no check {place}.")


ADAPTERS = (
    Adapter("kube-bench", "run",
            fields=(Field("node", FieldKind.K8S_NODE, "Kubernetes node name (the execution node itself)"),
                    Field("targets", FieldKind.CHOICE, "Benchmark section", required=False, default="node", choices=TARGETS),
                    Field("benchmark", FieldKind.CHOICE, "CIS benchmark version (default: detected)", required=False,
                          choices=BENCHMARKS)),
            processes=_processes, binaries=(KUBE_BENCH,), parse=_parse),
    import_adapter("kube-bench", lambda context, path: import_kube_bench_json(context.engagement, path), ".json",
                   rate=lambda context, path, summary: _rating(summary, "in the import"),
                   task=Task("import", "Review a scanner export", "Analyze an existing local output file; does not launch a scanner.")),
)
