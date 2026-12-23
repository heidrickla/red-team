from __future__ import annotations

import argparse
import getpass
import json
import shlex
import sys
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.base import ACTIONS, Adapter, FieldKind
from redteam_ai_toolkit.adapters.imports import IMPORT_KINDS
from redteam_ai_toolkit.approval_workflow import ApprovalWorkflow
from redteam_ai_toolkit.ai import (
    AiProviderType,
    HostedProviderConfig,
    OllamaInstance,
    check_ollama_health,
    next_ollama_id,
    validate_api_key_env,
    validate_hosted_url,
    validate_ollama_url,
)
from redteam_ai_toolkit.artifacts import EvidenceArtifact, next_artifact_id, sha256_file
from redteam_ai_toolkit.audit import AuditEvent, utc_now
from redteam_ai_toolkit.assistant import ScopeAwareAssistant
from redteam_ai_toolkit.attack import AttackMapper, AttackRegistry, AttackTactic
from redteam_ai_toolkit.cis import CisMapper, CisRegistry
from redteam_ai_toolkit.crypto import CryptoDomain, CryptoRegistry, CryptoReviewPlanner
from redteam_ai_toolkit.owasp import OwaspMapper, OwaspRegistry
from redteam_ai_toolkit.policy_packs import PolicyPackRegistry
from redteam_ai_toolkit.execution_nodes import (
    DEFAULT_ROOT,
    HOST_KEY_TYPES,
    ExecutionNode,
    NodeHealthChecker,
    RunnerType,
    next_node_id,
    pin_host_key,
)
from redteam_ai_toolkit.executors import USER_RE, ip_literal, node_root
from redteam_ai_toolkit.exploration import ExploratoryPlanner
from redteam_ai_toolkit.inventory import (
    Asset,
    AssetType,
    DiscoveryConfidence,
    DiscoveryNote,
    Endpoint,
    Persona,
    Service,
)
from redteam_ai_toolkit.lab_safety import LabSafetyPlan
from redteam_ai_toolkit.models import Engagement, EnvironmentProfile, Evidence, FindingStatus, OperatingMode, Severity
from redteam_ai_toolkit import case_judge, cases, ghidra, mcp_server, node_admin, node_setup, noise, retest
from redteam_ai_toolkit.autonomy import AutonomousController
from redteam_ai_toolkit.autonomy import status as autonomy_status
from redteam_ai_toolkit.llm_pool import controller_for, shared_pool, workspace_reviewer
from redteam_ai_toolkit.intercept import InterceptRule, check_rules, evaluate
from redteam_ai_toolkit.notifications import NotificationChannel, dispatch, finding_event, notify_finding
from redteam_ai_toolkit.identity_diff import compare as diff_compare
from redteam_ai_toolkit.oast import OastServer, OastStore
from redteam_ai_toolkit.repeater import RepeaterRequest
from redteam_ai_toolkit.repeater import send as repeater_send
from redteam_ai_toolkit.traffic import TrafficStore
from redteam_ai_toolkit.profiling import LabTargetProfiler
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.policy import CommandSafetyPolicy
from redteam_ai_toolkit.reporting import draft_finding
from redteam_ai_toolkit.runbooks import RunbookCategory, RunbookRegistry
from redteam_ai_toolkit.scenarios import ScenarioCategory, ScenarioRegistry, seed_scenario
from redteam_ai_toolkit.admin import assert_admin
from redteam_ai_toolkit.node_admin import find_node, record_node_check
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement, save_engagement, workspace_lock
from redteam_ai_toolkit.test_cases import TestCaseGenerator, TestCaseStatus
from redteam_ai_toolkit.tools import ToolCategory, ToolPlanner, ToolRegistry
from redteam_ai_toolkit.live_tools import LiveTools, ToolInterrupted, import_outcome
from redteam_ai_toolkit.workflow_actions import (
    add_allowed_technique,
    add_forbidden_action,
    apply_policy_pack_to,
    run_controls_command,
    run_scope_command,
    set_admin_authority,
    set_environment_profile,
    set_operating_mode,
    set_roe_notes,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="redteam-ai")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init-engagement", help="Create a new engagement workspace.")
    init.add_argument("workspace", type=Path)
    init.add_argument("--name", required=True)
    init.add_argument("--operator", required=True)

    show = sub.add_parser("show-engagement", help="Show engagement scope, evidence, and findings.")
    show.add_argument("workspace", type=Path)

    add_asset = sub.add_parser("add-asset", help="Add an explicitly authorized asset.")
    add_asset.add_argument("workspace", type=Path)
    add_asset.add_argument("asset")

    add_technique = sub.add_parser("add-technique", help="Add an explicitly authorized technique.")
    add_technique.add_argument("workspace", type=Path)
    add_technique.add_argument("technique")

    forbid_action = sub.add_parser("forbid-action", help="Add a forbidden action to the ROE.")
    forbid_action.add_argument("workspace", type=Path)
    forbid_action.add_argument("action")

    set_notes = sub.add_parser("set-notes", help="Set rules-of-engagement notes.")
    set_notes.add_argument("workspace", type=Path)
    set_notes.add_argument("notes")

    add_allow = sub.add_parser("allow-agent-item", help="Add an item to the agent allowlist.")
    add_allow.add_argument("workspace", type=Path)
    add_allow.add_argument("item")

    block_agent = sub.add_parser("block-agent-item", help="Add an item to the agent blocklist.")
    block_agent.add_argument("workspace", type=Path)
    block_agent.add_argument("item")

    remove_allow = sub.add_parser("remove-allowed-agent-item", help="Remove an item from the agent allowlist.")
    remove_allow.add_argument("workspace", type=Path)
    remove_allow.add_argument("item")

    remove_block = sub.add_parser("remove-blocked-agent-item", help="Remove an item from the agent blocklist.")
    remove_block.add_argument("workspace", type=Path)
    remove_block.add_argument("item")

    set_environment = sub.add_parser("set-environment", help="Set the engagement environment profile.")
    set_environment.add_argument("workspace", type=Path)
    set_environment.add_argument("profile", choices=[item.value for item in EnvironmentProfile])

    set_mode = sub.add_parser("set-mode", help="Set the operating mode: blue (defensive, every guardrail) or red (tests a blue team's defences).")
    set_mode.add_argument("workspace", type=Path)
    set_mode.add_argument("mode", choices=[item.value for item in OperatingMode])

    set_admin = sub.add_parser("set-admin", help="Set UX/UI admin authority controls.")
    set_admin.add_argument("workspace", type=Path)
    set_admin.add_argument("--admin-name", required=True)
    set_admin.add_argument("--current-actor", default="")
    set_admin.add_argument("--allow-non-admin-approvals", action="store_true")
    set_admin.add_argument("--allow-non-admin-controls", action="store_true")
    set_admin.add_argument("--allow-non-admin-execution", action="store_true")
    set_admin.add_argument("--notes", default="")

    add_ollama = sub.add_parser("add-ollama", help="Register a lab Ollama instance.")
    add_ollama.add_argument("workspace", type=Path)
    add_ollama.add_argument("--name", required=True)
    add_ollama.add_argument("--url", required=True)
    add_ollama.add_argument("--model", default="llama3.1")
    add_ollama.add_argument("--notes", default="")

    list_ollama = sub.add_parser("list-ollama", help="List registered Ollama instances.")
    list_ollama.add_argument("workspace", type=Path)

    use_ollama = sub.add_parser("use-ollama", help="Set the default Ollama instance and provider.")
    use_ollama.add_argument("workspace", type=Path)
    use_ollama.add_argument("ollama_id")

    check_ollama = sub.add_parser("check-ollama", help="Check an Ollama instance /api/tags endpoint.")
    check_ollama.add_argument("workspace", type=Path)
    check_ollama.add_argument("ollama_id")

    set_hosted = sub.add_parser(
        "set-hosted-provider",
        help="Configure an OpenAI-compatible hosted AI provider (API key by env-var name; never stored).",
    )
    set_hosted.add_argument("workspace", type=Path)
    set_hosted.add_argument("--base-url", required=True)
    set_hosted.add_argument("--model", required=True)
    set_hosted.add_argument(
        "--api-key-env",
        required=True,
        help="Name of the environment variable holding the API key (the key itself is never stored).",
    )

    set_provider = sub.add_parser("set-ai-provider", help="Select the active AI provider type.")
    set_provider.add_argument("workspace", type=Path)
    set_provider.add_argument("provider_type", choices=[item.value for item in AiProviderType])

    review = sub.add_parser("review-command", help="Review a proposed command without executing it.")
    review.add_argument("workspace", type=Path)
    review.add_argument("proposed_command")

    evidence = sub.add_parser("add-evidence", help="Add timestamped evidence to an engagement.")
    evidence.add_argument("workspace", type=Path)
    evidence.add_argument("--title", required=True)
    evidence.add_argument("--source", required=True)
    evidence.add_argument("--content", required=True)
    evidence.add_argument("--tag", action="append", default=[])

    artifact = sub.add_parser("add-artifact", help="Attach an evidence artifact path and SHA-256 hash.")
    artifact.add_argument("workspace", type=Path)
    artifact.add_argument("--title", required=True)
    artifact.add_argument("--type", required=True)
    artifact.add_argument("--path", required=True, type=Path)
    artifact.add_argument("--source", default="manual")
    artifact.add_argument("--notes", default="")

    finding = sub.add_parser("draft-finding", help="Draft a finding from existing evidence.")
    finding.add_argument("workspace", type=Path)
    finding.add_argument("--title", required=True)
    finding.add_argument("--severity", choices=[item.value for item in Severity], required=True)
    finding.add_argument("--evidence-id", action="append", required=True)
    finding.add_argument("--vuln-class", default="", help="A class such as sql-injection, used to suggest duplicates.")
    finding.add_argument("--asset", action="append", default=[], help="A host the finding concerns.")

    finding_status = sub.add_parser("set-finding-status", help="Move a finding through the lifecycle.")
    finding_status.add_argument("workspace", type=Path)
    finding_status.add_argument("finding_id")
    finding_status.add_argument("status", choices=[item.value for item in FindingStatus])
    finding_status.add_argument("--retest-notes", default="")

    recommend = sub.add_parser(
        "recommend-next-steps",
        help="Suggest safe, scope-aware next steps without executing commands.",
    )
    recommend.add_argument("workspace", type=Path)
    recommend.add_argument("operator_goal")

    explore = sub.add_parser("explore", help="Start an exploratory lab vulnerability-discovery thread.")
    explore.add_argument("workspace", type=Path)
    explore.add_argument("objective")

    observe = sub.add_parser("add-observation", help="Add an observation to an exploration thread.")
    observe.add_argument("workspace", type=Path)
    observe.add_argument("thread_id")
    observe.add_argument("observation")

    add_inventory_asset = sub.add_parser("add-inventory-asset", help="Add an asset to the attack surface inventory.")
    add_inventory_asset.add_argument("workspace", type=Path)
    add_inventory_asset.add_argument("--name", required=True)
    add_inventory_asset.add_argument("--type", choices=[item.value for item in AssetType], required=True)
    add_inventory_asset.add_argument("--address", default="")
    add_inventory_asset.add_argument("--tag", action="append", default=[])
    add_inventory_asset.add_argument("--notes", default="")

    add_service = sub.add_parser("add-service", help="Add a discovered service to an inventory asset.")
    add_service.add_argument("workspace", type=Path)
    add_service.add_argument("asset_id")
    add_service.add_argument("--name", required=True)
    add_service.add_argument("--protocol", default="")
    add_service.add_argument("--port", type=int)
    add_service.add_argument("--product", default="")
    add_service.add_argument("--notes", default="")

    add_endpoint = sub.add_parser("add-endpoint", help="Add a discovered endpoint to an inventory asset.")
    add_endpoint.add_argument("workspace", type=Path)
    add_endpoint.add_argument("asset_id")
    add_endpoint.add_argument("--path", required=True)
    add_endpoint.add_argument("--method", default="GET")
    add_endpoint.add_argument("--public", action="store_true")
    add_endpoint.add_argument("--role-hint", default="")
    add_endpoint.add_argument("--notes", default="")

    add_persona = sub.add_parser("add-persona", help="Add a test persona or role to the attack surface model.")
    add_persona.add_argument("workspace", type=Path)
    add_persona.add_argument("--name", required=True)
    add_persona.add_argument("--role", required=True)
    add_persona.add_argument("--notes", default="")

    add_discovery = sub.add_parser("add-discovery", help="Record a learned discovery note.")
    add_discovery.add_argument("workspace", type=Path)
    add_discovery.add_argument("--title", required=True)
    add_discovery.add_argument("--detail", required=True)
    add_discovery.add_argument("--source", default="manual")
    add_discovery.add_argument("--confidence", choices=[item.value for item in DiscoveryConfidence], default="medium")
    add_discovery.add_argument("--tag", action="append", default=[])

    generate_tests = sub.add_parser("generate-tests", help="Generate exploratory test cases from learned discovery.")
    generate_tests.add_argument("workspace", type=Path)
    generate_tests.add_argument("--objective", default="")
    generate_tests.add_argument("--save-board", action="store_true")

    list_test_cases = sub.add_parser("list-test-cases", help="List persistent test-case board items.")
    list_test_cases.add_argument("workspace", type=Path)

    set_test_status = sub.add_parser("set-test-status", help="Update a persistent test-case status.")
    set_test_status.add_argument("workspace", type=Path)
    set_test_status.add_argument("test_id")
    set_test_status.add_argument("status", choices=[item.value for item in TestCaseStatus])

    profile_target = sub.add_parser("profile-target", help="Create a safe IP-only lab target profile plan.")
    profile_target.add_argument("workspace", type=Path)
    profile_target.add_argument("ip_address")

    list_crypto = sub.add_parser("list-crypto-checks", help="List cryptography review checks.")
    list_crypto.add_argument("--domain", choices=[item.value for item in CryptoDomain])

    inspect_crypto = sub.add_parser("inspect-crypto-check", help="Show one cryptography review check.")
    inspect_crypto.add_argument("check_name")

    crypto_review = sub.add_parser("generate-crypto-review", help="Generate a crypto review plan from learned context.")
    crypto_review.add_argument("workspace", type=Path)
    crypto_review.add_argument("--objective", default="")

    list_attack = sub.add_parser("list-attack-techniques", help="List MITRE ATT&CK techniques in the registry.")
    list_attack.add_argument("--tactic", choices=[item.value for item in AttackTactic])

    inspect_attack = sub.add_parser("inspect-attack-technique", help="Show one MITRE ATT&CK technique.")
    inspect_attack.add_argument("technique_id")

    suggest_attack = sub.add_parser(
        "suggest-attack-mapping",
        help="Suggest ATT&CK techniques for a finding or free text (review only, not applied).",
    )
    suggest_attack.add_argument("workspace", type=Path)
    suggest_attack.add_argument("--finding-id", default="")
    suggest_attack.add_argument("--text", default="")

    map_attack = sub.add_parser(
        "map-finding-attack",
        help="Record analyst-confirmed ATT&CK technique IDs on a finding.",
    )
    map_attack.add_argument("workspace", type=Path)
    map_attack.add_argument("finding_id")
    map_attack.add_argument("technique_id", nargs="+")

    sub.add_parser("list-owasp-categories", help="List OWASP Top 10 categories.")

    inspect_owasp = sub.add_parser("inspect-owasp-category", help="Show one OWASP Top 10 category.")
    inspect_owasp.add_argument("category_id")

    suggest_owasp = sub.add_parser(
        "suggest-owasp-mapping",
        help="Suggest OWASP categories for a finding or free text (review only, not applied).",
    )
    suggest_owasp.add_argument("workspace", type=Path)
    suggest_owasp.add_argument("--finding-id", default="")
    suggest_owasp.add_argument("--text", default="")

    map_owasp = sub.add_parser(
        "map-finding-owasp",
        help="Record analyst-confirmed OWASP category IDs on a finding.",
    )
    map_owasp.add_argument("workspace", type=Path)
    map_owasp.add_argument("finding_id")
    map_owasp.add_argument("category_id", nargs="+")

    sub.add_parser("list-policy-packs", help="List engagement policy packs.")

    inspect_pack = sub.add_parser("inspect-policy-pack", help="Show one policy pack.")
    inspect_pack.add_argument("pack_name")

    apply_pack = sub.add_parser(
        "apply-policy-pack",
        help="Apply a policy pack's environment, techniques, and guardrails to an engagement.",
    )
    apply_pack.add_argument("workspace", type=Path)
    apply_pack.add_argument("pack_name")

    sub.add_parser("list-cis-controls", help="List CIS Critical Security Controls (v8).")

    inspect_cis = sub.add_parser("inspect-cis-control", help="Show one CIS Control.")
    inspect_cis.add_argument("control_id")

    suggest_cis = sub.add_parser(
        "suggest-cis-mapping",
        help="Suggest CIS Controls for a finding or free text (review only, not applied).",
    )
    suggest_cis.add_argument("workspace", type=Path)
    suggest_cis.add_argument("--finding-id", default="")
    suggest_cis.add_argument("--text", default="")

    map_cis = sub.add_parser(
        "map-finding-cis",
        help="Record analyst-confirmed CIS Control IDs on a finding.",
    )
    map_cis.add_argument("workspace", type=Path)
    map_cis.add_argument("finding_id")
    map_cis.add_argument("control_id", nargs="+")

    add_node = sub.add_parser("add-node", help="Register an SSH execution node and pin its host key.")
    add_node.add_argument("workspace", type=Path)
    add_node.add_argument("--name", required=True)
    add_node.add_argument("--address", required=True, help="IP literal; hostnames are never resolved.")
    add_node.add_argument("--user", required=True, help="POSIX account the console logs in as.")
    add_node.add_argument("--port", type=int, default=22)
    add_node.add_argument("--identity-file", required=True, type=Path, help="SSH private key file on this host.")
    host_key = add_node.add_mutually_exclusive_group(required=True)
    host_key.add_argument("--host-key", help="The node's public host key as '<type> <base64>'.")
    host_key.add_argument("--host-key-file", type=Path, help="A file holding the host key, such as ssh-keyscan output.")
    add_node.add_argument("--root", default=DEFAULT_ROOT, help="The node's managed-run root directory.")
    add_node.add_argument("--data-root", default="", help="Node-side tool data directory; default <root>/data.")
    add_node.add_argument("--os-label", default="Ubuntu 24.04")
    add_node.add_argument("--notes", default="")

    list_nodes = sub.add_parser("list-nodes", help="List registered execution nodes.")
    list_nodes.add_argument("workspace", type=Path)

    check_node = sub.add_parser("check-node", help="Check a node against the pinned node manifest; READY only on a match.")
    check_node.add_argument("workspace", type=Path)
    check_node.add_argument("node_id")

    setup = sub.add_parser("setup", help="Set up an Ubuntu 24.04 machine as an execution node, asking what it needs.")
    setup.add_argument("workspace", type=Path)
    setup.add_argument("--address", default="", help="The machine's IP address.")
    setup.add_argument("--user", default="", help="A user on it that may use sudo; the tools run as this user.")
    setup.add_argument("--port", type=int, help="Its SSH port; default 22.")
    setup.add_argument("--name", default="", help="The node's name; default node-01 and up.")
    setup.add_argument("--fingerprint", default="", help="The machine's host key fingerprint (SHA256:...), instead of a yes.")
    setup.add_argument("--password-file", type=Path, help="A file holding the user's password, instead of typing it.")

    update_node = sub.add_parser("update-node", help="Install this version's tools on a node again and check it.")
    update_node.add_argument("workspace", type=Path)
    update_node.add_argument("node_id")
    update_node.add_argument("--password-file", type=Path, help="A file holding the user's password, instead of typing it.")

    remove_node = sub.add_parser("remove-node", help="Forget a node and say what stays on its machine.")
    remove_node.add_argument("workspace", type=Path)
    remove_node.add_argument("node_id")

    prepare = sub.add_parser("prepare", help="Prepare a managed tool run for review; nothing executes until it is started.")
    prepare.add_argument("workspace", type=Path)
    prepare.add_argument("tool")
    prepare.add_argument("action", nargs="?", choices=ACTIONS, default="run")
    prepare.add_argument("--node", default="", help="Execution node ID; omit to run on the console host.")
    prepare.add_argument("--option", action="append", default=[], metavar="KEY=VALUE", help="One typed field; repeat per field.")
    prepare.add_argument("--fields", action="store_true", help="Print the tool action's fields and prepare nothing.")

    start = sub.add_parser("start", help="Start a prepared managed run as the admin and wait for it to finish.")
    start.add_argument("workspace", type=Path)
    start.add_argument("run_id")

    stop = sub.add_parser("stop", help="Cancel a prepared managed run, or stop a running one at its next checkpoint.")
    stop.add_argument("workspace", type=Path)
    stop.add_argument("run_id")

    sweep = sub.add_parser("sweep", help="Run a definition's light estate sweep and compare it with the last one.")
    sweep.add_argument("workspace", type=Path)
    sweep.add_argument("--definition", type=Path, required=True, help="The sweep definition (TOML).")
    sweep.add_argument("--node", default="", help="Execution node ID; omit to run on this host.")
    sweep.add_argument("--plan", action="store_true", help="Print the blocks the sweep would scan and run nothing.")
    sweep.add_argument("--check-manifest", type=Path, help="Import existing host and configuration check reports.")
    sweep.add_argument("--render", metavar="SWEEP_ID", default="",
                       help="Print a finished sweep's report again with today's known-state list, and run nothing.")

    list_runs = sub.add_parser("list-runs", help="List managed runs, newest first.")
    list_runs.add_argument("workspace", type=Path)
    list_runs.add_argument("--status", default="", help="Only runs in this status, such as pending or completed.")
    list_runs.add_argument("--limit", type=int, default=50)

    show_run = sub.add_parser("show-run", help="Print one managed run's record as JSON.")
    show_run.add_argument("workspace", type=Path)
    show_run.add_argument("run_id")

    plan_execution = sub.add_parser("plan-execution", help="Show prepared managed runs awaiting approval; runs nothing.")
    plan_execution.add_argument("workspace", type=Path)
    plan_execution.add_argument("run_id", nargs="?", default="")

    list_approvals = sub.add_parser("list-approvals", help="List managed runs awaiting approval and earlier node-command approvals.")
    list_approvals.add_argument("workspace", type=Path)

    approve = sub.add_parser("approve", help="Approve a prepared managed run, which is its admin start.")
    approve.add_argument("workspace", type=Path)
    approve.add_argument("run_id")

    deny = sub.add_parser("deny", help="Deny a prepared managed run before it starts.")
    deny.add_argument("workspace", type=Path)
    deny.add_argument("run_id")

    import_nmap = sub.add_parser("import-nmap", help="Import Nmap XML into the attack surface inventory.")
    import_nmap.add_argument("workspace", type=Path)
    import_nmap.add_argument("path", type=Path)

    import_nuclei = sub.add_parser("import-nuclei", help="Import Nuclei JSONL into discovery notes.")
    import_nuclei.add_argument("workspace", type=Path)
    import_nuclei.add_argument("path", type=Path)

    import_ffuf = sub.add_parser("import-ffuf", help="Import FFUF JSON endpoints into an asset.")
    import_ffuf.add_argument("workspace", type=Path)
    import_ffuf.add_argument("asset_id")
    import_ffuf.add_argument("path", type=Path)

    import_openapi = sub.add_parser("import-openapi", help="Import OpenAPI JSON endpoints into an asset.")
    import_openapi.add_argument("workspace", type=Path)
    import_openapi.add_argument("asset_id")
    import_openapi.add_argument("path", type=Path)

    import_graphql = sub.add_parser("import-graphql", help="Import GraphQL schema endpoints into an asset.")
    import_graphql.add_argument("workspace", type=Path)
    import_graphql.add_argument("asset_id")
    import_graphql.add_argument("path", type=Path)

    for name, help_text in [
        ("import-nessus", "Import Nessus XML report items into discovery notes."),
        ("import-openvas", "Import OpenVAS XML report items into discovery notes."),
        ("import-zeek", "Import Zeek log rows into telemetry discovery notes."),
        ("import-suricata", "Import Suricata EVE JSONL alerts into discovery notes."),
        ("import-bloodhound", "Import BloodHound relationship JSON into the knowledge graph."),
        ("import-sigma", "Import Sigma YAML as a detection opportunity note."),
        ("import-burp", "Import Burp Suite issue XML into discovery notes."),
    ]:
        parser_item = sub.add_parser(name, help=help_text)
        parser_item.add_argument("workspace", type=Path)
        parser_item.add_argument("path", type=Path)

    import_prowler = sub.add_parser(
        "import-prowler",
        help="Import Prowler cloud posture JSON (native or OCSF) into discovery notes.",
    )
    import_prowler.add_argument("workspace", type=Path)
    import_prowler.add_argument("path", type=Path)
    import_prowler.add_argument(
        "--include-passing",
        action="store_true",
        help="Also import passing checks (default imports only failing checks).",
    )

    safety = sub.add_parser("set-lab-safety", help="Set rollback/snapshot metadata for lab testing.")
    safety.add_argument("workspace", type=Path)
    safety.add_argument("--snapshot-reference", default="")
    safety.add_argument("--rollback-owner", default="")
    safety.add_argument("--approved-test-path", default="/tmp/redteam-ai-simulations")
    safety.add_argument("--canary-prefix", default="redteam-ai-canary")
    safety.add_argument("--no-snapshot-required", action="store_true")
    safety.add_argument("--notes", default="")

    report = sub.add_parser("generate-report", help="Generate a Markdown report.")
    report.add_argument("workspace", type=Path)
    report.add_argument("--out", type=Path)

    list_scenarios = sub.add_parser("list-scenarios", help="List realistic lab example scenarios.")
    list_scenarios.add_argument("--category", choices=[item.value for item in ScenarioCategory])

    inspect_scenario = sub.add_parser("inspect-scenario", help="Show one realistic lab example scenario.")
    inspect_scenario.add_argument("scenario_name")

    seed_example = sub.add_parser("seed-example", help="Seed a realistic lab example into the engagement.")
    seed_example.add_argument("workspace", type=Path)
    seed_example.add_argument("scenario_name")

    list_tools = sub.add_parser("list-tools", help="List known external tools and risk metadata.")
    list_tools.add_argument("--category", choices=[item.value for item in ToolCategory])

    inspect_tool = sub.add_parser("inspect-tool", help="Show metadata for one tool.")
    inspect_tool.add_argument("tool_name")

    plan_tool = sub.add_parser(
        "plan-tool",
        help="Plan safe use of a tool without executing it.",
    )
    plan_tool.add_argument("workspace", type=Path)
    plan_tool.add_argument("tool_name")
    plan_tool.add_argument("objective")

    list_runbooks = sub.add_parser("list-runbooks", help="List common authorized-access runbooks.")
    list_runbooks.add_argument("--category", choices=[item.value for item in RunbookCategory])

    inspect_runbook = sub.add_parser("inspect-runbook", help="Show one authorized-access runbook.")
    inspect_runbook.add_argument("runbook_name")

    serve_ui = sub.add_parser("serve-ui", help="Run the local browser UI for an engagement.")
    serve_ui.add_argument("workspace", type=Path)
    serve_ui.add_argument("--host", default="127.0.0.1")
    serve_ui.add_argument("--port", type=int, default=8765)

    sub.add_parser("show-policy", help="Print the default command safety policy terms.")

    traffic_search = sub.add_parser("traffic-search", help="Search recorded HTTP exchanges.")
    traffic_search.add_argument("workspace", type=Path)
    traffic_search.add_argument("--host", default="")
    traffic_search.add_argument("--contains", default="", help="A substring the URL must contain.")
    traffic_search.add_argument("--body", default="", help="A substring the request or response body must contain.")
    traffic_search.add_argument("--limit", type=int, default=10)

    traffic_get = sub.add_parser("traffic-get", help="Show one recorded exchange by id.")
    traffic_get.add_argument("workspace", type=Path)
    traffic_get.add_argument("exchange_id")

    repeater = sub.add_parser("repeater-send", help="Send one hand-built request under the engagement's scope.")
    repeater.add_argument("workspace", type=Path)
    repeater.add_argument("--method", default="GET")
    repeater.add_argument("--url", required=True)
    repeater.add_argument("--header", action="append", default=[], help="A 'Name: value' header; repeatable.")
    repeater.add_argument("--body", default="")
    repeater.add_argument("--timeout", type=float, default=30.0)
    repeater.add_argument("--insecure", action="store_true", help="Skip TLS verification.")

    diff_identity = sub.add_parser("diff-identity", help="Compare two recorded exchanges for BOLA/IDOR.")
    diff_identity.add_argument("workspace", type=Path)
    diff_identity.add_argument("baseline_id")
    diff_identity.add_argument("comparison_id")

    oast_mint = sub.add_parser("oast-mint", help="Mint an OAST callback token.")
    oast_mint.add_argument("workspace", type=Path)
    oast_mint.add_argument("--label", required=True)
    oast_mint.add_argument("--ttl", type=int, default=60, help="Lifetime in minutes.")

    oast_poll = sub.add_parser("oast-poll", help="Poll an OAST token for callbacks.")
    oast_poll.add_argument("workspace", type=Path)
    oast_poll.add_argument("token")
    oast_poll.add_argument("--after", type=int, default=0)
    oast_poll.add_argument("--limit", type=int, default=50)

    oast_serve = sub.add_parser("oast-serve", help="Run the loopback OAST listener until interrupted.")
    oast_serve.add_argument("workspace", type=Path)
    oast_serve.add_argument("--host", default="127.0.0.1")
    oast_serve.add_argument("--port", type=int, default=0)
    oast_serve.add_argument("--public-url", default="", help="The public base URL a tunnel exposes.")

    notify_add = sub.add_parser("notify-add-channel", help="Add a notification channel.")
    notify_add.add_argument("workspace", type=Path)
    notify_add.add_argument("--name", required=True)
    notify_add.add_argument("--kind", required=True, choices=["webhook", "email"])
    notify_add.add_argument("--min-severity", default="Info", choices=[item.value for item in Severity])
    notify_add.add_argument("--url", default="", help="Webhook URL.")
    notify_add.add_argument("--token-env", default="", help="Env var holding the webhook bearer token.")
    notify_add.add_argument("--smtp-host", default="")
    notify_add.add_argument("--smtp-port", type=int, default=587)
    notify_add.add_argument("--smtp-user", default="")
    notify_add.add_argument("--password-env", default="")
    notify_add.add_argument("--mail-from", default="")
    notify_add.add_argument("--mail-to", action="append", default=[])
    notify_add.add_argument("--allow-local", action="store_true", help="Permit a private or loopback webhook host.")

    notify_list = sub.add_parser("notify-list", help="List notification channels.")
    notify_list.add_argument("workspace", type=Path)

    notify_remove = sub.add_parser("notify-remove-channel", help="Remove a notification channel by name.")
    notify_remove.add_argument("workspace", type=Path)
    notify_remove.add_argument("name")

    notify_test = sub.add_parser("notify-test", help="Send a synthetic finding event to the channels.")
    notify_test.add_argument("workspace", type=Path)
    notify_test.add_argument("--severity", default="High", choices=[item.value for item in Severity])

    case_cand = sub.add_parser("case-candidates", help="Suggest findings that may report the same defect.")
    case_cand.add_argument("workspace", type=Path)
    case_cand.add_argument("finding_id")
    case_merge = sub.add_parser("case-merge", help="Group findings that share one root cause into a case (admin).")
    case_merge.add_argument("workspace", type=Path)
    case_merge.add_argument("--finding", action="append", required=True, dest="findings")
    case_merge.add_argument("--title", default="")
    case_merge.add_argument("--reason", required=True, help="The shared root cause: endpoint, parameter, missing check.")
    case_review = sub.add_parser("case-review", help="Ask the models which candidates are the same defect (admin).")
    case_review.add_argument("workspace", type=Path)
    case_review.add_argument("finding_id")
    case_review.add_argument("--apply", action="store_true", help="Merge the pairs the judge calls merged.")
    case_split = sub.add_parser("case-unmerge", help="Remove a finding from a case and block re-merging (admin).")
    case_split.add_argument("workspace", type=Path)
    case_split.add_argument("case_id")
    case_split.add_argument("finding_id")
    case_split.add_argument("--reason", required=True)
    case_list = sub.add_parser("case-list", help="List finding cases and the defect count.")
    case_list.add_argument("workspace", type=Path)
    case_report = sub.add_parser("case-report", help="Write a case's unified report from a file (admin).")
    case_report.add_argument("workspace", type=Path)
    case_report.add_argument("case_id")
    case_report.add_argument("--file", required=True, type=Path)
    case_report.add_argument("--severity", required=True, choices=[item.value for item in Severity])
    case_report.add_argument("--severity-reason", required=True)
    case_report.add_argument("--version", required=True, type=int, help="The case version you read.")

    ad = sub.add_parser("ad-recon", help="Active Directory recon: DNS SRV, then each domain controller's rootDSE and SMB posture (admin).")
    ad.add_argument("workspace", type=Path)
    ad.add_argument("dns_server", help="An in-scope IP that answers DNS for the domain, usually a domain controller.")
    ad.add_argument("domain", help="The AD domain name, such as corp.example.")
    ad.add_argument("--node", default="", help="Execution node for the nmap posture step.")
    ad.add_argument("--no-posture", action="store_true", help="Skip the nmap SMB and LDAP posture step.")
    ad.add_argument("--dns-port", type=int, default=53)

    g_status = sub.add_parser("ghidra-status", help="Whether Ghidra can run here: version, JDK, running jobs.")
    g_status.add_argument("workspace", type=Path)
    g_an = sub.add_parser("ghidra-analyze", help="Start a Ghidra analysis of a binary inside the workspace (admin).")
    g_an.add_argument("workspace", type=Path)
    g_an.add_argument("path", help="Path relative to the workspace.")
    g_job = sub.add_parser("ghidra-job", help="Poll a Ghidra job.")
    g_job.add_argument("workspace", type=Path)
    g_job.add_argument("job_id")
    g_fn = sub.add_parser("ghidra-functions", help="List a job's functions.")
    g_fn.add_argument("workspace", type=Path)
    g_fn.add_argument("job_id")
    g_fn.add_argument("--query", default="")
    g_fn.add_argument("--offset", type=int)
    g_fn.add_argument("--limit", type=int)
    g_dc = sub.add_parser("ghidra-decompile", help="Decompile one function by address.")
    g_dc.add_argument("workspace", type=Path)
    g_dc.add_argument("job_id")
    g_dc.add_argument("address")
    g_st = sub.add_parser("ghidra-strings", help="Printable strings of a job.")
    g_st.add_argument("workspace", type=Path)
    g_st.add_argument("job_id")
    g_st.add_argument("--min-length", type=int)
    g_st.add_argument("--offset", type=int)
    g_st.add_argument("--limit", type=int)
    g_sf = sub.add_parser("ghidra-surface", help="Functions ranked by attack-surface score (a review prior).")
    g_sf.add_argument("workspace", type=Path)
    g_sf.add_argument("job_id")
    g_sf.add_argument("--band", default="", choices=["", *ghidra.BANDS])
    g_sf.add_argument("--category", default="")
    g_sf.add_argument("--min-score", type=int)
    g_sf.add_argument("--limit", type=int)
    sub.add_parser("noise-status", help="Show the noise governor profile (NOISE_PROFILE) and its limits.")
    retest_proof = sub.add_parser("finding-proof", help="Name the exchanges and marker a retest replays (admin).")
    retest_proof.add_argument("workspace", type=Path)
    retest_proof.add_argument("finding_id")
    retest_proof.add_argument("--poc-exchange", default=None, help="Recorded exchange that proved the defect.")
    retest_proof.add_argument("--control-exchange", default=None, help="Recorded exchange that must keep working after a fix.")
    retest_proof.add_argument("--marker", default=None, help="Text the response shows while the defect is present.")
    retest_run = sub.add_parser("retest-run", help="Replay a finding's proof request and record the verdict (admin).")
    retest_run.add_argument("workspace", type=Path)
    retest_run.add_argument("finding_id")
    retest_run.add_argument("--notes", default="")
    retest_rec = sub.add_parser("retest-record", help="Record a retest done by hand (admin).")
    retest_rec.add_argument("workspace", type=Path)
    retest_rec.add_argument("finding_id")
    retest_rec.add_argument("--verdict", required=True, choices=list(retest.VERDICTS))
    retest_rec.add_argument("--summary", required=True)
    retest_rec.add_argument("--evidence-file", required=True, type=Path)
    retest_rec.add_argument("--notes", default="")
    retest_list = sub.add_parser("retest-list", help="List retests, newest last.")
    retest_list.add_argument("workspace", type=Path)
    retest_list.add_argument("finding_id", nargs="?", default="")

    auto_status = sub.add_parser("autonomy-status", help="Show the autonomous mode's budget and held runs.")
    auto_status.add_argument("workspace", type=Path)

    auto_arm = sub.add_parser("autonomy-arm", help="Refill the autonomous action budget (admin).")
    auto_arm.add_argument("workspace", type=Path)

    auto_run = sub.add_parser("autonomy-run", help="Work the prepared runs under the autonomous mode.")
    auto_run.add_argument("workspace", type=Path)
    auto_run.add_argument("--max-ticks", type=int, default=20)
    auto_run.add_argument("--interval", type=float, default=2.0)
    auto_run.add_argument("--once", action="store_true", help="Make one pass and stop.")
    auto_run.add_argument("--plan", action="store_true", help="Let the configured models propose new runs.")

    mcp_on = sub.add_parser("mcp-enable", help="Turn the /mcp server on (it is off by default).")
    mcp_on.add_argument("workspace", type=Path)
    mcp_off = sub.add_parser("mcp-disable", help="Turn the /mcp server off.")
    mcp_off.add_argument("workspace", type=Path)
    mcp_sources = sub.add_parser("mcp-sources", help="Limit /mcp to source addresses or ranges; none lists all.")
    mcp_sources.add_argument("workspace", type=Path)
    mcp_sources.add_argument("source", nargs="*")
    mcp_new = sub.add_parser("mcp-token-create", help="Mint an /mcp access token; it is shown once.")
    mcp_new.add_argument("workspace", type=Path)
    mcp_new.add_argument("--name", required=True)
    mcp_new.add_argument("--scope", default="read", choices=["read", "control"])
    mcp_new.add_argument("--days", type=int, default=30)
    mcp_list = sub.add_parser("mcp-token-list", help="List /mcp tokens and the server state.")
    mcp_list.add_argument("workspace", type=Path)
    mcp_revoke = sub.add_parser("mcp-token-revoke", help="Revoke an /mcp token by id.")
    mcp_revoke.add_argument("workspace", type=Path)
    mcp_revoke.add_argument("token_id")
    mcp_audit = sub.add_parser("mcp-audit", help="Show the latest /mcp calls.")
    mcp_audit.add_argument("workspace", type=Path)
    mcp_audit.add_argument("--limit", type=int, default=25)

    pool_status = sub.add_parser("model-status", help="Show the model pool and each member's breaker.")
    pool_status.add_argument("workspace", type=Path)

    rule_add = sub.add_parser("intercept-add-rule", help="Add or replace an intercept rule (allow, ask or deny).")
    rule_add.add_argument("workspace", type=Path)
    rule_add.add_argument("--name", required=True)
    rule_add.add_argument("--action", required=True, choices=["allow", "ask", "deny"])
    rule_add.add_argument("--pattern", required=True)
    rule_add.add_argument("--regex", action="store_true", help="Treat the pattern as a regular expression.")
    rule_add.add_argument("--target", default="tool_input", choices=["tool_name", "tool_input"])
    rule_add.add_argument("--message", default="")
    rule_add.add_argument("--disabled", action="store_true")

    rule_list = sub.add_parser("intercept-list", help="List intercept rules.")
    rule_list.add_argument("workspace", type=Path)

    rule_remove = sub.add_parser("intercept-remove-rule", help="Remove an intercept rule by name.")
    rule_remove.add_argument("workspace", type=Path)
    rule_remove.add_argument("name")

    rule_test = sub.add_parser("intercept-test", help="Show which rule a hypothetical run would hit.")
    rule_test.add_argument("workspace", type=Path)
    rule_test.add_argument("--tool", required=True)
    rule_test.add_argument("--run-action", default="run")
    rule_test.add_argument("--option", action="append", default=[], metavar="KEY=VALUE")
    rule_test.add_argument("--argv", default="", help="A command line to match, as one string.")
    return parser


def transaction(function: Callable[[argparse.Namespace], int | None]) -> Callable[[argparse.Namespace], int | None]:
    """A command that loads, changes and saves the engagement holds the workspace lock from load to save."""
    @wraps(function)
    def wrapped(args: argparse.Namespace) -> int | None:
        with workspace_lock(args.workspace):
            return function(args)
    return wrapped


def managed(function: Callable[[argparse.Namespace], int | None]) -> Callable[[argparse.Namespace], int]:
    """Node and managed-run commands answer a refusal as one JSON line and exit 1, never a traceback."""
    @wraps(function)
    def wrapped(args: argparse.Namespace) -> int:
        try:
            return function(args) or 0
        except (ValueError, KeyError, PermissionError, OSError, ToolInterrupted) as exc:
            print(json.dumps({"error": str(exc.args[0]) if isinstance(exc, KeyError) and exc.args else str(exc)}))
            return 1
    return wrapped


def _finished(job: dict[str, Any]) -> int:
    print(json.dumps(job, indent=2))
    return 1 if job.get("status") in {"failed", "cancelled", "interrupted"} else 0


def _host_key_from_file(path: Path) -> str:
    """The pinned key from a file of '<type> <base64>' or ssh-keyscan lines; ed25519 first when several are given."""
    if path.stat().st_size > 65536:
        raise ValueError("The host key file is larger than 64 KiB.")
    keys = []
    for line in path.read_text(encoding="utf-8").splitlines():
        tokens = line.split()
        if not tokens or tokens[0].startswith("#"):
            continue
        offset = 0 if tokens[0] in HOST_KEY_TYPES else 1
        if len(tokens) >= offset + 2 and tokens[offset] in HOST_KEY_TYPES:
            keys.append(" ".join(tokens[offset:offset + 2]))
    if not keys:
        raise ValueError(f"{path} holds no SSH public host key.")
    return next((key for key in keys if key.startswith("ssh-ed25519 ")), keys[0])


@managed
@transaction
def add_node(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    name = args.name.strip()
    if not name:
        raise ValueError("The node needs a name.")
    if not USER_RE.fullmatch(args.user):
        raise ValueError("The node user must be a POSIX account name.")
    if not 1 <= args.port <= 65535:
        raise ValueError("The node SSH port must be between 1 and 65535.")
    identity = args.identity_file.expanduser().resolve()
    if not identity.is_file():
        raise ValueError(f"The SSH key file {identity} does not exist on this host.")
    root = node_root(args.root)
    node = ExecutionNode(
        id=next_node_id(engagement), name=name, runner_type=RunnerType.SSH, address=ip_literal(args.address),
        username=args.user, os_label=args.os_label, working_directory=root, port=args.port,
        identity_file=str(identity), data_root=node_root(args.data_root or f"{root}/data"), notes=args.notes,
    )
    pin_host_key(args.workspace, node, args.host_key if args.host_key is not None else _host_key_from_file(args.host_key_file))
    engagement.execution_nodes.append(node)
    engagement.audit_log.append(AuditEvent.create(
        "add-node", engagement.operator, node_id=node.id, name=node.name, address=node.address, port=node.port,
    ).to_json())
    save_engagement(args.workspace, engagement)
    print(f"Added execution node {node.id}: {node.username}@{node.address}:{node.port}, host key pinned in {node.known_hosts_file}.")
    print(f"It is planned until check-node finds every pinned tool: check-node {args.workspace} {node.id}")


def list_nodes(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    if not engagement.execution_nodes:
        print("No execution nodes registered.")
    for node in engagement.execution_nodes:
        pinned = "host key pinned" if node.known_hosts_file and Path(node.known_hosts_file).is_file() else "host key not pinned"
        tools = ",".join(sorted(node.available_tools)) or "no tools verified"
        print(f"{node.id}\t{node.name}\t{node.username}@{node.address}:{node.port}\t{node.status.value}\t{pinned}\t{tools}")


def _print_fields(adapter: Adapter) -> None:
    if adapter.action == "import":
        where = "imports a saved file on the console host"
    else:
        where = "runs on the console host or an execution node" if adapter.remote else "runs on the console host only"
    print(f"{adapter.tool} {adapter.action}: {where}{', and sends network traffic' if adapter.network else ''}.")
    for item in adapter.fields:
        detail = [item.kind.value, "required" if item.required else "optional"]
        if item.default:
            detail.append(f"default {item.default}")
        if item.choices:
            detail.append("one of " + ", ".join(item.choices))
        if item.kind is FieldKind.INT:
            detail.append(f"{item.minimum} to {item.maximum}")
        elif item.maximum:
            detail.append(f"at most {item.maximum}")
        print(f"  --option {item.name}=...\t{item.label} ({'; '.join(detail)})")
    if not adapter.fields:
        print("  No fields.")


def _options(raw: list[str], adapter: Adapter) -> dict[str, str]:
    names = {item.name for item in adapter.fields}
    options: dict[str, str] = {}
    for item in raw:
        key, separator, value = item.partition("=")
        key = key.strip()
        if not separator or not key:
            raise ValueError(f"Give each option as key=value, not {item!r}.")
        if key not in names:
            raise ValueError(f"{adapter.tool} {adapter.action} has no field {key!r}; its fields are "
                             f"{', '.join(sorted(names)) or 'none'}.")
        if key in options:
            raise ValueError(f"Option {key} is given twice.")
        options[key] = value
    return options


@managed
def prepare_run(args: argparse.Namespace) -> None:
    adapter = adapters.adapter(args.tool, args.action)
    if args.fields:
        _print_fields(adapter)
        return
    job = LiveTools(args.workspace).prepare(args.tool, args.action, args.node, **_options(args.option, adapter))
    print(json.dumps(job, indent=2))


@managed
def start_run(args: argparse.Namespace) -> int:
    return _finished(LiveTools(args.workspace).start(args.run_id, background=False))


@managed
def run_sweep(args: argparse.Namespace) -> int:
    from redteam_ai_toolkit import sweep

    definition = sweep.load_definition(args.definition)
    if args.plan:
        for name, block in sweep.blocks(definition):
            print(f"{name}\t{block}")
        for item in definition.exclusions:
            print(f"excluded\t{item.network}\t{item.reason}")
        return 0
    if args.render:
        print(sweep.rerender(args.workspace, args.render, definition.known), end="")
        return 0
    record = sweep.Sweep(args.workspace, definition, args.node, check_manifest=args.check_manifest).execute()
    print(json.dumps({key: record[key] for key in ("id", "status", "counts", "failed")}))
    print(f"Report: {args.workspace / sweep.SWEEPS / record['id'] / 'report.md'}")
    return 1 if record["failed"] else 0


@managed
def stop_run(args: argparse.Namespace) -> None:
    job = LiveTools(args.workspace).stop(args.run_id)
    print(json.dumps({"id": job["id"], "tool": job["tool"], "action": job["action"], "status": job["status"],
                      "stop_requested": job.get("stop_requested", False)}))


@managed
def list_runs(args: argparse.Namespace) -> None:
    jobs = LiveTools(args.workspace).list(limit=None)
    jobs = [job for job in jobs if not args.status or job["status"] == args.status][:max(args.limit, 0)]
    if not jobs:
        print("No managed runs.")
    for job in jobs:
        targets = ",".join(target["value"] for target in job.get("targets", [])) or "-"
        print(f"{job['id']}\t{job['status']}\t{job['tool']} {job['action']}\t{job.get('node_id') or 'console'}\t"
              f"{job['created_at']}\t{targets}")


@managed
def show_run(args: argparse.Namespace) -> None:
    print(json.dumps(LiveTools(args.workspace).get(args.run_id), indent=2))


@transaction
def init_engagement(args: argparse.Namespace) -> None:
    engagement = Engagement(name=args.name, operator=args.operator)
    engagement.admin_authority.admin_name = args.operator
    engagement.audit_log.append(
        AuditEvent.create("init-engagement", args.operator, name=args.name).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Created engagement workspace: {args.workspace}")


def show_engagement(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    roe = engagement.rules_of_engagement
    print(f"Name: {engagement.name}")
    print(f"Operator: {engagement.operator}")
    print("Allowed assets:")
    for item in roe.allowed_assets or ["None recorded"]:
        print(f"- {item}")
    print("Allowed techniques:")
    for item in roe.allowed_techniques or ["None recorded"]:
        print(f"- {item}")
    print("Forbidden actions:")
    for item in roe.forbidden_actions or ["None recorded"]:
        print(f"- {item}")
    print(f"ROE notes: {roe.notes or 'None recorded'}")
    print(f"Environment profile: {roe.environment_profile.value}")
    print(f"Evidence records: {len(engagement.evidence)}")
    print(f"Findings: {len(engagement.findings)}")
    print(f"Audit events: {len(engagement.audit_log)}")
    print(f"Admin authority: {engagement.admin_authority.admin_name or engagement.operator}")
    print("Agent allowlist:")
    for item in engagement.agent_controls.allowlist or ["None recorded"]:
        print(f"- {item}")
    print("Agent blocklist:")
    for item in engagement.agent_controls.blocklist or ["None recorded"]:
        print(f"- {item}")


def add_asset(args: argparse.Namespace) -> None:
    # The typed scope command, as the engagement's operator: admin, Freeze/Stop, blocklist and parser all apply.
    result = run_scope_command(args.workspace, f"/allow {args.asset}")
    if not result["ok"]:
        raise SystemExit(result["message"])
    print(result["message"])


def add_technique(args: argparse.Namespace) -> None:
    # The checked authorization write: admin, Freeze/Stop, the workspace lock and the audit row.
    if add_allowed_technique(args.workspace, args.technique):
        print(f"Added authorized technique: {args.technique}")
    else:
        print(f"Authorized technique already recorded: {args.technique}")


def forbid_action(args: argparse.Namespace) -> None:
    if add_forbidden_action(args.workspace, args.action):
        print(f"Added forbidden action: {args.action}")
    else:
        print(f"Forbidden action already recorded: {args.action}")


def set_notes(args: argparse.Namespace) -> None:
    # Notes are rules of engagement: admin, Freeze/Stop, the workspace lock and the audit row, as the operator.
    set_roe_notes(args.workspace, args.notes)
    print("Updated rules-of-engagement notes.")


def _agent_list_item(args: argparse.Namespace, list_name: str, *, add: bool) -> None:
    # The checked operation the chat uses too: admin, Freeze/Stop and the audit row, as the engagement's operator.
    print(run_controls_command(args.workspace, list_name, args.item, add=add)["message"])


def allow_agent_item(args: argparse.Namespace) -> None:
    _agent_list_item(args, "allowlist", add=True)


def block_agent_item(args: argparse.Namespace) -> None:
    _agent_list_item(args, "blocklist", add=True)


def remove_allowed_agent_item(args: argparse.Namespace) -> None:
    _agent_list_item(args, "allowlist", add=False)


def remove_blocked_agent_item(args: argparse.Namespace) -> None:
    _agent_list_item(args, "blocklist", add=False)


def set_mode(args: argparse.Namespace) -> None:
    set_operating_mode(args.workspace, OperatingMode(args.mode))
    print(f"Updated operating mode: {args.mode}")


def set_environment(args: argparse.Namespace) -> None:
    set_environment_profile(args.workspace, EnvironmentProfile(args.profile))
    print(f"Updated environment profile: {args.profile}")


def set_admin(args: argparse.Namespace) -> None:
    from redteam_ai_toolkit.admin import AdminAuthority

    authority = AdminAuthority(
        admin_name=args.admin_name,
        require_admin_for_approvals=not args.allow_non_admin_approvals,
        require_admin_for_freeze_resume_stop=not args.allow_non_admin_controls,
        require_admin_for_execution=not args.allow_non_admin_execution,
        notes=args.notes,
    )
    set_admin_authority(args.workspace, lambda engagement: authority, actor=args.current_actor or None,
                        audit_action="set-admin")
    print(f"Updated admin authority: {args.admin_name}")


@transaction
def add_ollama(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    instance = OllamaInstance(
        id=next_ollama_id(engagement.ai_settings),
        name=args.name,
        base_url=validate_ollama_url(args.url),
        default_model=args.model,
        enabled=True,
        notes=args.notes,
    )
    engagement.ai_settings.ollama_instances.append(instance)
    if not engagement.ai_settings.default_ollama_instance_id:
        engagement.ai_settings.default_ollama_instance_id = instance.id
        engagement.ai_settings.provider_type = AiProviderType.OLLAMA
    engagement.audit_log.append(
        AuditEvent.create(
            "add-ollama",
            engagement.operator,
            ollama_id=instance.id,
            base_url=instance.base_url,
            model=instance.default_model,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added Ollama instance: {instance.id}")


def list_ollama(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    print(f"Provider: {engagement.ai_settings.provider_type.value}")
    for instance in engagement.ai_settings.ollama_instances:
        default = " default" if instance.id == engagement.ai_settings.default_ollama_instance_id else ""
        print(f"{instance.id}\t{instance.name}\t{instance.base_url}\t{instance.default_model}{default}")


@transaction
def use_ollama(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    instance = next(item for item in engagement.ai_settings.ollama_instances if item.id == args.ollama_id)
    engagement.ai_settings.default_ollama_instance_id = instance.id
    engagement.ai_settings.provider_type = AiProviderType.OLLAMA
    engagement.audit_log.append(
        AuditEvent.create(
            "use-ollama",
            engagement.operator,
            ollama_id=instance.id,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Using Ollama instance: {instance.id}")


def check_ollama(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    instance = next(item for item in engagement.ai_settings.ollama_instances if item.id == args.ollama_id)
    result = check_ollama_health(instance)
    print(result)


@transaction
def set_hosted_provider(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    base_url = validate_hosted_url(args.base_url)
    validate_api_key_env(args.api_key_env)
    engagement.ai_settings.hosted_provider = HostedProviderConfig(
        base_url=base_url,
        model=args.model,
        api_key_env=args.api_key_env,
    )
    engagement.ai_settings.provider_type = AiProviderType.HOSTED
    engagement.audit_log.append(
        AuditEvent.create(
            "set-hosted-provider",
            engagement.operator,
            base_url=base_url,
            model=args.model,
            api_key_env=args.api_key_env,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Configured hosted provider: {base_url} model={args.model}")
    print(f"API key read at runtime from environment variable: {args.api_key_env}")


@transaction
def set_ai_provider(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    provider_type = AiProviderType(args.provider_type)
    engagement.ai_settings.provider_type = provider_type
    engagement.audit_log.append(
        AuditEvent.create(
            "set-ai-provider",
            engagement.operator,
            provider_type=provider_type.value,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"AI provider set to: {provider_type.value}")


@transaction
def review_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    review = CommandSafetyPolicy().review(args.proposed_command, engagement.rules_of_engagement.operating_mode)
    engagement.audit_log.append(
        AuditEvent.create(
            "review-command",
            engagement.operator,
            proposed_command=args.proposed_command,
            decision=review.decision.value,
            reasons=review.reasons,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Decision: {review.decision.value}")
    for reason in review.reasons:
        print(f"- {reason}")
    for reminder in review.reminders:
        print(f"- {reminder}")


@transaction
def add_evidence(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    item = Evidence(
        id=engagement.next_evidence_id(),
        title=args.title,
        source=args.source,
        content=args.content,
        created_at=utc_now(),
        tags=args.tag,
    )
    engagement.evidence.append(item)
    engagement.audit_log.append(
        AuditEvent.create("add-evidence", engagement.operator, evidence_id=item.id).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added evidence: {item.id}")


@transaction
def add_artifact(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    artifact = EvidenceArtifact(
        id=next_artifact_id(len(engagement.evidence_artifacts)),
        title=args.title,
        artifact_type=args.type,
        path=str(args.path),
        sha256=sha256_file(args.path),
        source=args.source,
        notes=args.notes,
    )
    engagement.evidence_artifacts.append(artifact)
    engagement.audit_log.append(
        AuditEvent.create(
            "add-artifact",
            engagement.operator,
            artifact_id=artifact.id,
            path=artifact.path,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added artifact: {artifact.id}")


@transaction
def add_finding(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    finding = draft_finding(
        engagement,
        title=args.title,
        severity=Severity(args.severity),
        evidence_ids=args.evidence_id,
    )
    finding.vuln_class = args.vuln_class.strip()
    finding.asset_ids = [item.strip() for item in args.asset if item.strip()]
    engagement.findings.append(finding)
    notify_finding(engagement, finding)
    engagement.audit_log.append(
        AuditEvent.create("draft-finding", engagement.operator, finding_id=finding.id).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Drafted finding: {finding.id}")


@transaction
def set_finding_status(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    finding = next(item for item in engagement.findings if item.id == args.finding_id)
    finding.status = FindingStatus(args.status)
    notify_finding(engagement, finding, "finding_status_changed")
    if args.retest_notes:
        finding.retest_notes = args.retest_notes
    engagement.audit_log.append(
        AuditEvent.create(
            "set-finding-status",
            engagement.operator,
            finding_id=args.finding_id,
            status=args.status,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Updated finding {args.finding_id}: {args.status}")


def recommend_next_steps(args: argparse.Namespace) -> None:
    # Inference may call a provider, so it runs on a read; only the audit row is written in a transaction.
    recommendation = ScopeAwareAssistant().recommend_next_steps(
        load_engagement(args.workspace),
        operator_goal=args.operator_goal,
    )
    with engagement_transaction(args.workspace) as engagement:
        engagement.audit_log.append(
            AuditEvent.create(
                "recommend-next-steps",
                engagement.operator,
                operator_goal=args.operator_goal,
            ).to_json()
        )
    print(recommendation.summary)
    print("Next steps:")
    for step in recommendation.next_steps:
        print(f"- {step}")
    print("Blocked considerations:")
    for item in recommendation.blocked_considerations:
        print(f"- {item}")


@transaction
def explore(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    thread = ExploratoryPlanner().start(engagement, args.objective)
    engagement.exploration_threads.append(thread)
    engagement.audit_log.append(
        AuditEvent.create(
            "start-exploration",
            engagement.operator,
            exploration_id=thread.id,
            objective=args.objective,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Started exploration: {thread.id}")
    print(f"Hypothesis: {thread.hypothesis}")
    print("Next questions:")
    for item in thread.next_questions:
        print(f"- {item}")
    print("Suggested actions:")
    for item in thread.suggested_actions:
        print(f"- {item}")


@transaction
def add_observation(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    thread = next(
        item for item in engagement.exploration_threads if item.id == args.thread_id
    )
    ExploratoryPlanner().add_observation(thread, args.observation)
    engagement.audit_log.append(
        AuditEvent.create(
            "add-exploration-observation",
            engagement.operator,
            exploration_id=args.thread_id,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Updated exploration: {thread.id}")
    print(f"Status: {thread.status.value}")
    print("Next questions:")
    for item in thread.next_questions:
        print(f"- {item}")


@transaction
def add_inventory_asset(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    asset = Asset(
        id=engagement.attack_surface.next_asset_id(),
        name=args.name,
        asset_type=AssetType(args.type),
        address=args.address,
        tags=args.tag,
        notes=args.notes,
    )
    engagement.attack_surface.assets.append(asset)
    engagement.audit_log.append(
        AuditEvent.create(
            "add-inventory-asset",
            engagement.operator,
            asset_id=asset.id,
            name=asset.name,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added inventory asset: {asset.id}")


@transaction
def add_service(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    asset = engagement.attack_surface.find_asset(args.asset_id)
    asset.services.append(
        Service(
            name=args.name,
            protocol=args.protocol,
            port=args.port,
            product=args.product,
            notes=args.notes,
        )
    )
    engagement.audit_log.append(
        AuditEvent.create(
            "add-service",
            engagement.operator,
            asset_id=args.asset_id,
            service=args.name,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added service to {args.asset_id}: {args.name}")


@transaction
def add_endpoint(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    asset = engagement.attack_surface.find_asset(args.asset_id)
    asset.endpoints.append(
        Endpoint(
            path=args.path,
            method=args.method.upper(),
            auth_required=not args.public,
            role_hint=args.role_hint,
            notes=args.notes,
        )
    )
    engagement.audit_log.append(
        AuditEvent.create(
            "add-endpoint",
            engagement.operator,
            asset_id=args.asset_id,
            path=args.path,
            method=args.method.upper(),
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added endpoint to {args.asset_id}: {args.method.upper()} {args.path}")


@transaction
def add_persona(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    engagement.attack_surface.personas.append(
        Persona(name=args.name, role=args.role, notes=args.notes)
    )
    engagement.audit_log.append(
        AuditEvent.create(
            "add-persona",
            engagement.operator,
            name=args.name,
            role=args.role,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added persona: {args.name}")


@transaction
def add_discovery(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    note = DiscoveryNote(
        id=engagement.attack_surface.next_discovery_id(),
        title=args.title,
        detail=args.detail,
        source=args.source,
        confidence=DiscoveryConfidence(args.confidence),
        tags=args.tag,
    )
    engagement.attack_surface.discovery_notes.append(note)
    engagement.audit_log.append(
        AuditEvent.create(
            "add-discovery",
            engagement.operator,
            discovery_id=note.id,
            title=note.title,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Added discovery note: {note.id}")


@transaction
def generate_tests(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    tests = TestCaseGenerator().generate(engagement, objective=args.objective)
    if args.save_board:
        engagement.test_cases = tests
        engagement.audit_log.append(
            AuditEvent.create(
                "save-test-board",
                engagement.operator,
                generated_count=len(tests),
                objective=args.objective,
            ).to_json()
        )
        save_engagement(args.workspace, engagement)
    print(f"Generated {len(tests)} test cases")
    for test in tests:
        print(f"{test.id}\t{test.category.value}\t{test.title}")


def list_test_cases(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    for test in engagement.test_cases:
        print(f"{test.id}\t{test.status.value}\t{test.category.value}\t{test.title}")


@transaction
def set_test_status(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    test = next(item for item in engagement.test_cases if item.id == args.test_id)
    test.status = TestCaseStatus(args.status)
    engagement.audit_log.append(
        AuditEvent.create(
            "set-test-status",
            engagement.operator,
            test_id=args.test_id,
            status=args.status,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Updated test {args.test_id}: {args.status}")


@transaction
def profile_target(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    profile = LabTargetProfiler().profile(engagement, args.ip_address)
    engagement.audit_log.append(
        AuditEvent.create(
            "profile-target",
            engagement.operator,
            ip_address=profile.ip_address,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Target: {profile.ip_address}")
    print(f"Likely role: {profile.likely_role}")
    print("Discovery steps:")
    for item in profile.discovery_steps:
        print(f"- {item}")
    print("Impact simulations:")
    for item in profile.impact_simulations:
        print(f"- {item}")
    print("Warnings:")
    for item in profile.warnings or ["None"]:
        print(f"- {item}")


def list_crypto_checks(args: argparse.Namespace) -> None:
    domain = CryptoDomain(args.domain) if args.domain else None
    for check in CryptoRegistry().list(domain=domain):
        print(f"{check.name}\t{check.domain.value}\t{check.summary}")


def inspect_crypto_check(args: argparse.Namespace) -> None:
    check = CryptoRegistry().get(args.check_name)
    print(f"Name: {check.name}")
    print(f"Domain: {check.domain.value}")
    print(f"Summary: {check.summary}")
    print("Review questions:")
    for item in check.review_questions:
        print(f"- {item}")
    print("Evidence to collect:")
    for item in check.evidence_to_collect:
        print(f"- {item}")
    print("Common pitfalls:")
    for item in check.common_pitfalls:
        print(f"- {item}")
    print("Hardening guidance:")
    for item in check.hardening_guidance:
        print(f"- {item}")


@transaction
def generate_crypto_review(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    plan = CryptoReviewPlanner().plan(engagement, objective=args.objective)
    engagement.audit_log.append(
        AuditEvent.create(
            "generate-crypto-review",
            engagement.operator,
            objective=plan.objective,
            check_count=len(plan.checks),
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Objective: {plan.objective}")
    print("Learned context:")
    for item in plan.learned_context:
        print(f"- {item}")
    print("Checks:")
    for check in plan.checks:
        print(f"- {check.name}: {check.summary}")


def list_attack_techniques(args: argparse.Namespace) -> None:
    tactic = AttackTactic(args.tactic) if args.tactic else None
    for technique in AttackRegistry().list(tactic=tactic):
        tactics = ", ".join(item.value for item in technique.tactics)
        print(f"{technique.id}\t{technique.name}\t{tactics}\t{technique.summary}")


def inspect_attack_technique(args: argparse.Namespace) -> None:
    technique = AttackRegistry().get(args.technique_id)
    print(f"ID: {technique.id}")
    print(f"Name: {technique.name}")
    print(f"Tactics: {', '.join(item.value for item in technique.tactics)}")
    print(f"Summary: {technique.summary}")
    print("Detection guidance:")
    for item in technique.detection_guidance:
        print(f"- {item}")


@transaction
def suggest_attack_mapping(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    mapper = AttackMapper()
    if args.finding_id:
        suggestions = mapper.suggest_for_finding(engagement, args.finding_id)
        subject = args.finding_id
    elif args.text:
        suggestions = mapper.suggest_for_text(args.text)
        subject = "provided text"
    else:
        raise SystemExit("Provide --finding-id or --text to suggest ATT&CK mappings.")
    engagement.audit_log.append(
        AuditEvent.create(
            "suggest-attack-mapping",
            engagement.operator,
            finding_id=args.finding_id or None,
            suggestion_count=len(suggestions),
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"ATT&CK suggestions for {subject} (review only; confirm with map-finding-attack):")
    if not suggestions:
        print("- No technique keywords matched. Map manually if appropriate.")
        return
    for suggestion in suggestions:
        matched = ", ".join(suggestion.matched_keywords)
        print(f"- {suggestion.technique.label()} [score {suggestion.score}: {matched}]")


@transaction
def map_finding_attack(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    finding = next((item for item in engagement.findings if item.id == args.finding_id), None)
    if finding is None:
        known = ", ".join(item.id for item in engagement.findings) or "none"
        raise SystemExit(f"Unknown finding '{args.finding_id}'. Known findings: {known}")
    registry = AttackRegistry()
    resolved = [registry.get(technique_id).id for technique_id in args.technique_id]
    added = [tid for tid in resolved if tid not in finding.attack_technique_ids]
    finding.attack_technique_ids.extend(added)
    engagement.audit_log.append(
        AuditEvent.create(
            "map-finding-attack",
            engagement.operator,
            finding_id=finding.id,
            technique_ids=resolved,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    if added:
        print(f"Mapped {finding.id} to ATT&CK techniques: {', '.join(added)}")
    else:
        print(f"No new techniques added; {finding.id} already maps to: {', '.join(resolved)}")


def list_owasp_categories(args: argparse.Namespace) -> None:
    for category in OwaspRegistry().list():
        print(f"{category.id}\t{category.name}\t{category.summary}")


def inspect_owasp_category(args: argparse.Namespace) -> None:
    category = OwaspRegistry().get(args.category_id)
    print(f"ID: {category.id}")
    print(f"Name: {category.name}")
    print(f"Summary: {category.summary}")
    print("Verification questions:")
    for item in category.verification_questions:
        print(f"- {item}")
    print("Remediation:")
    for item in category.remediation:
        print(f"- {item}")


@transaction
def suggest_owasp_mapping(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    mapper = OwaspMapper()
    if args.finding_id:
        suggestions = mapper.suggest_for_finding(engagement, args.finding_id)
        subject = args.finding_id
    elif args.text:
        suggestions = mapper.suggest_for_text(args.text)
        subject = "provided text"
    else:
        raise SystemExit("Provide --finding-id or --text to suggest OWASP mappings.")
    engagement.audit_log.append(
        AuditEvent.create(
            "suggest-owasp-mapping",
            engagement.operator,
            finding_id=args.finding_id or None,
            suggestion_count=len(suggestions),
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"OWASP suggestions for {subject} (review only; confirm with map-finding-owasp):")
    if not suggestions:
        print("- No category keywords matched. Map manually if appropriate.")
        return
    for suggestion in suggestions:
        matched = ", ".join(suggestion.matched_keywords)
        print(f"- {suggestion.category.label()} [score {suggestion.score}: {matched}]")


@transaction
def map_finding_owasp(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    finding = next((item for item in engagement.findings if item.id == args.finding_id), None)
    if finding is None:
        known = ", ".join(item.id for item in engagement.findings) or "none"
        raise SystemExit(f"Unknown finding '{args.finding_id}'. Known findings: {known}")
    registry = OwaspRegistry()
    resolved = [registry.get(category_id).id for category_id in args.category_id]
    added = [cid for cid in resolved if cid not in finding.owasp_category_ids]
    finding.owasp_category_ids.extend(added)
    engagement.audit_log.append(
        AuditEvent.create(
            "map-finding-owasp",
            engagement.operator,
            finding_id=finding.id,
            category_ids=resolved,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    if added:
        print(f"Mapped {finding.id} to OWASP categories: {', '.join(added)}")
    else:
        print(f"No new categories added; {finding.id} already maps to: {', '.join(resolved)}")


def list_policy_packs(args: argparse.Namespace) -> None:
    for pack in PolicyPackRegistry().list():
        print(f"{pack.name}\t{pack.environment_profile.value}\t{pack.summary}")


def inspect_policy_pack(args: argparse.Namespace) -> None:
    pack = PolicyPackRegistry().get(args.pack_name)
    print(f"Name: {pack.name}")
    print(f"Environment: {pack.environment_profile.value}")
    print(f"Summary: {pack.summary}")
    print("Allowed techniques:")
    for item in pack.allowed_techniques:
        print(f"- {item}")
    print("Forbidden actions:")
    for item in pack.forbidden_actions:
        print(f"- {item}")
    print("Agent allowlist:")
    for item in pack.agent_allowlist:
        print(f"- {item}")
    print("Agent blocklist:")
    for item in pack.agent_blocklist:
        print(f"- {item}")
    if pack.notes:
        print(f"Notes: {pack.notes}")


def apply_policy_pack_command(args: argparse.Namespace) -> None:
    pack = PolicyPackRegistry().get(args.pack_name)
    application = apply_policy_pack_to(args.workspace, pack)
    print(f"Applied policy pack: {pack.name}")
    print(f"Environment set to: {application.environment_profile}")
    print(f"Allowed techniques added: {len(application.allowed_techniques_added)}")
    print(f"Forbidden actions added: {len(application.forbidden_actions_added)}")
    print(f"Agent allowlist added: {len(application.agent_allowlist_added)}")
    print(f"Agent blocklist added: {len(application.agent_blocklist_added)}")


def list_cis_controls(args: argparse.Namespace) -> None:
    for control in CisRegistry().list():
        print(f"{control.id}\t{control.name}\t{control.summary}")


def inspect_cis_control(args: argparse.Namespace) -> None:
    control = CisRegistry().get(args.control_id)
    print(f"ID: {control.id}")
    print(f"Name: {control.name}")
    print(f"Summary: {control.summary}")
    print("Key safeguards:")
    for item in control.key_safeguards:
        print(f"- {item}")


@transaction
def suggest_cis_mapping(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    mapper = CisMapper()
    if args.finding_id:
        suggestions = mapper.suggest_for_finding(engagement, args.finding_id)
        subject = args.finding_id
    elif args.text:
        suggestions = mapper.suggest_for_text(args.text)
        subject = "provided text"
    else:
        raise SystemExit("Provide --finding-id or --text to suggest CIS mappings.")
    engagement.audit_log.append(
        AuditEvent.create(
            "suggest-cis-mapping",
            engagement.operator,
            finding_id=args.finding_id or None,
            suggestion_count=len(suggestions),
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"CIS suggestions for {subject} (review only; confirm with map-finding-cis):")
    if not suggestions:
        print("- No control keywords matched. Map manually if appropriate.")
        return
    for suggestion in suggestions:
        matched = ", ".join(suggestion.matched_keywords)
        print(f"- {suggestion.control.label()} [score {suggestion.score}: {matched}]")


@transaction
def map_finding_cis(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    finding = next((item for item in engagement.findings if item.id == args.finding_id), None)
    if finding is None:
        known = ", ".join(item.id for item in engagement.findings) or "none"
        raise SystemExit(f"Unknown finding '{args.finding_id}'. Known findings: {known}")
    registry = CisRegistry()
    resolved = [registry.get(control_id).id for control_id in args.control_id]
    added = [cid for cid in resolved if cid not in finding.cis_control_ids]
    finding.cis_control_ids.extend(added)
    engagement.audit_log.append(
        AuditEvent.create(
            "map-finding-cis",
            engagement.operator,
            finding_id=finding.id,
            control_ids=resolved,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    if added:
        print(f"Mapped {finding.id} to CIS controls: {', '.join(added)}")
    else:
        print(f"No new controls added; {finding.id} already maps to: {', '.join(resolved)}")


@managed
def check_node(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    node = find_node(engagement, args.node_id)
    # The probe runs without the workspace lock, which would otherwise hold off the console for its duration.
    result = NodeHealthChecker().check(node)
    record_node_check(args.workspace, node, result, "check-node")
    print(f"Node: {node.id} {node.name}")
    print(f"Status: {node.status.value}")
    print(f"Identity: {result.identity or 'unknown'}")
    print(f"Hostname: {result.hostname or 'unknown'}")
    print(f"Working directory OK: {result.working_directory_ok}")
    print("Available tools:")
    for tool, version in result.available_tools.items():
        print(f"- {tool}: {version}")
    print("Missing tools:")
    for tool in result.missing_tools or ["None"]:
        print(f"- {tool}")
    print("Warnings:")
    for warning in result.warnings or ["None"]:
        print(f"- {warning}")


def guided(function: Callable[[argparse.Namespace], int | None]) -> Callable[[argparse.Namespace], int]:
    """The commands that ask a person questions answer a refusal in plain words on stderr and exit 1."""
    @wraps(function)
    def wrapped(args: argparse.Namespace) -> int:
        try:
            return function(args) or 0
        except KeyboardInterrupt:
            print("\nStopped. Run the same command again to carry on.", file=sys.stderr)
        except (ValueError, PermissionError, OSError) as exc:
            print(f"Stopped: {exc}", file=sys.stderr)
        return 1
    return wrapped


def _read_password(path: Path | None, user: str, address: str) -> str:
    if path is not None:
        if path.stat().st_size > 4096:
            raise ValueError(f"{path} is too large to hold a password.")
        return path.read_text(encoding="utf-8").rstrip("\r\n")
    if not sys.stdin.isatty():
        raise ValueError("Without a terminal, give the password's file with --password-file.")
    return getpass.getpass(f"Password of {user} on {address} (used now, not kept): ")


def _ask(given: str, question: str, option: str) -> str:
    if given:
        return given
    if not sys.stdin.isatty():
        raise ValueError(f"Without a terminal, give {option}.")
    return input(question).strip()


def _run_setup(workspace: Path, payload: dict[str, Any], password_file: Path | None, user: str, address: str) -> int:
    shown: list[tuple[int, str]] = []

    def report(step: int, detail: str) -> None:
        if not shown or shown[-1][0] != step:
            print(f"[{step + 1}/{len(node_setup.STEPS)}] {node_setup.STEPS[step]}", flush=True)
        if detail:
            print(f"      {detail}", flush=True)
        shown.append((step, detail))

    for attempt in range(1, 4):
        try:
            result = node_setup.set_up(workspace, payload, _read_password(password_file, user, address), report)
            break
        except node_setup.PasswordRefused as exc:
            if password_file or attempt == 3:
                raise
            print(exc)
    node, check = result["node"], result["result"]
    print(f"{node['name']} ({node['id']}) is {'ready' if check['ok'] else 'not ready'}: "
          f"{len(check['available_tools'])} tools match, {len(check['missing_tools'])} do not.")
    for line in [f"Not installed: {item}" for item in result["failed"]] + check["warnings"]:
        print(f"- {line}")
    if not check["ok"]:
        print(f"Try again with: redteam-ai update-node {workspace} {node['id']}\n"
              "If the same tools still differ after that, update this console.")
        return 1
    if result["next_step"]:
        print(result["next_step"])
    return 0


@guided
def setup_node(args: argparse.Namespace) -> int:
    if not (args.workspace / "engagement.json").is_file():
        raise ValueError(f"There is no engagement at {args.workspace}. Make one first: "
                         f"redteam-ai init-engagement {args.workspace} --name <name> --operator <you>")
    address = ip_literal(_ask(args.address, "IP address of the Ubuntu 24.04 machine: ", "--address"))
    user = _ask(args.user, "User on it that may use sudo (the tools run as this user): ", "--user")
    port = args.port or int(_ask("" if sys.stdin.isatty() else "22", "SSH port [22]: ", "--port") or 22)
    if node := node_setup.registered_node(args.workspace, address, port):
        print(f"{address} port {port} is already {node.name} ({node.id}); updating it.")
        return _run_setup(args.workspace, {"id": node.id}, args.password_file, node.username, address)
    host_key = node_setup.read_host_key(args.workspace, address, port, user)
    if args.fingerprint:
        if args.fingerprint != host_key.fingerprint:
            raise ValueError(f"The machine at {address} shows {host_key.fingerprint}, not the fingerprint you gave. Nothing was changed.")
    else:
        print(f"\nThe machine at {address} shows this host key fingerprint:\n  {host_key.fingerprint}")
        print(f"Compare it on the machine itself:\n  {node_setup.compare_command(host_key)}")
        print("\nSetting it up:")
        for change in node_setup.CHANGES:
            print(f"- {change}")
        if _ask("", "\nIs that its fingerprint, and may setup make these changes? [y/N]: ", "--fingerprint").lower() not in {"y", "yes"}:
            print("Nothing was changed.")
            return 1
    payload = {"name": args.name, "address": address, "port": port, "username": user, "host_key": host_key.key}
    return _run_setup(args.workspace, payload, args.password_file, user, address)


@guided
def update_node(args: argparse.Namespace) -> int:
    node = find_node(load_engagement(args.workspace), args.node_id)
    return _run_setup(args.workspace, {"id": node.id}, args.password_file, node.username, node.address)


@guided
def remove_node(args: argparse.Namespace) -> None:
    removed = node_admin.remove_node(args.workspace, args.node_id)
    node = removed["node"]
    print(f"Removed {node['name']} ({node['id']}) from this engagement. The machine {node['address']} was not contacted.")
    print(f"These stay on it. To clear one, sign in there as {node['username']} and run its command:")
    for item in removed["left"]:
        print(f"- {item['what']}:\n    {item['clear']}")


def _print_plan(job: dict[str, Any], workspace: Path) -> None:
    print(f"Run {job['id']}: {job['tool']} {job['action']} on {job.get('host') or 'console'} ({job['status']}), "
          f"prepared by {job.get('requested_by') or 'unknown'} at {job['created_at']}")
    print("Targets: " + (", ".join(f"{item['kind']} {item['value']}" for item in job.get("targets", [])) or "none"))
    print("Options: " + json.dumps(job.get("options", {}), ensure_ascii=False))
    for index, argv in enumerate(job.get("argv", []), start=1):
        print(f"Step {index}: {shlex.join(argv)}")
    if not job.get("argv"):
        print("Steps: in-process on the console host")
    if job["status"] == "pending":
        print(f"Approve to start it as the admin: approve {workspace} {job['id']}")


@managed
def plan_execution(args: argparse.Namespace) -> None:
    workflow = ApprovalWorkflow(args.workspace)
    jobs = [workflow.runs.get(args.run_id)] if args.run_id else workflow.pending()
    if not jobs:
        print("No prepared managed runs await approval; prepare one with: prepare <workspace> <tool> [run|import] --option key=value")
    for index, job in enumerate(jobs):
        if index:
            print()
        _print_plan(job, args.workspace)


def list_approvals(args: argparse.Namespace) -> None:
    workflow = ApprovalWorkflow(args.workspace)
    pending, legacy = workflow.pending(), workflow.legacy()
    if not pending and not legacy:
        print("No approvals.")
    for job in pending:
        print(f"{job['id']}\tpending managed run\t{job.get('node_id') or 'console'}\t{job['tool']} {job['action']}")
    for approval in legacy:
        print(f"{approval.id}\t{approval.status.value}\t{approval.node_id}\t{approval.command}")


@managed
def approve_request(args: argparse.Namespace) -> int:
    return _finished(ApprovalWorkflow(args.workspace).approve(args.run_id, background=False))


@managed
def deny_request(args: argparse.Namespace) -> None:
    job = ApprovalWorkflow(args.workspace).deny(args.run_id)
    print(json.dumps({"id": job["id"], "tool": job["tool"], "action": job["action"], "status": job["status"]}))


@managed
def import_saved_output(args: argparse.Namespace) -> int:
    """import-<kind>: a managed import run of the saved file, reported by run ID with what it published and kept out."""
    options = {"asset_id": getattr(args, "asset_id", "")}
    if getattr(args, "include_passing", False):
        options["include_passing"] = "yes"
    tool = IMPORT_KINDS[args.command.removeprefix("import-")]
    outcome = import_outcome(LiveTools(args.workspace).import_file(tool, str(args.path), **options))
    print(json.dumps(outcome))
    return 0 if outcome["status"] == "completed" else 1


@transaction
def set_lab_safety(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    engagement.lab_safety = LabSafetyPlan(
        snapshot_required=not args.no_snapshot_required,
        snapshot_reference=args.snapshot_reference,
        rollback_owner=args.rollback_owner,
        approved_test_path=args.approved_test_path,
        canary_prefix=args.canary_prefix,
        notes=args.notes,
    )
    engagement.audit_log.append(
        AuditEvent.create(
            "set-lab-safety",
            engagement.operator,
            snapshot_required=engagement.lab_safety.snapshot_required,
            snapshot_reference=engagement.lab_safety.snapshot_reference,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print("Updated lab safety metadata.")


def generate_report(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    report = generate_markdown_report(engagement, LiveTools(args.workspace).list(limit=None))
    if args.out:
        args.out.write_text(report, encoding="utf-8")
        print(f"Wrote report: {args.out}")
    else:
        print(report)


def list_scenarios(args: argparse.Namespace) -> None:
    category = ScenarioCategory(args.category) if args.category else None
    for scenario in ScenarioRegistry().list(category=category):
        print(f"{scenario.name}\t{scenario.category.value}\t{scenario.summary}")


def inspect_scenario(args: argparse.Namespace) -> None:
    scenario = ScenarioRegistry().get(args.scenario_name)
    print(f"Name: {scenario.name}")
    print(f"Category: {scenario.category.value}")
    print(f"Summary: {scenario.summary}")
    print(f"Learning goal: {scenario.learning_goal}")
    print("Suggested objectives:")
    for item in scenario.suggested_objectives:
        print(f"- {item}")
    print("Analyst prompts:")
    for item in scenario.analyst_prompts:
        print(f"- {item}")


@transaction
def seed_example(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    scenario = ScenarioRegistry().get(args.scenario_name)
    seeded = seed_scenario(engagement, scenario)
    engagement.audit_log.append(
        AuditEvent.create(
            "seed-example",
            engagement.operator,
            scenario_name=scenario.name,
            asset_ids=seeded["asset_ids"],
            discovery_ids=seeded["discovery_ids"],
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Seeded scenario: {scenario.name}")
    print(f"Assets: {', '.join(seeded['asset_ids']) or 'none'}")
    print(f"Discoveries: {', '.join(seeded['discovery_ids']) or 'none'}")


def list_tools(args: argparse.Namespace) -> None:
    category = ToolCategory(args.category) if args.category else None
    for tool in ToolRegistry().list(category=category):
        print(f"{tool.name}\t{tool.category.value}\t{tool.risk.value}\t{tool.summary}")


def inspect_tool(args: argparse.Namespace) -> None:
    tool = ToolRegistry().get(args.tool_name)
    print(f"Name: {tool.name}")
    print(f"Category: {tool.category.value}")
    print(f"Risk: {tool.risk.value}")
    print(f"Summary: {tool.summary}")
    print("Prerequisites:")
    for item in tool.prerequisites:
        print(f"- {item}")
    print("Command templates:")
    for item in tool.command_templates or ["No command template; use the native UI/workflow."]:
        print(f"- {item}")
    print("Evidence outputs:")
    for item in tool.evidence_outputs:
        print(f"- {item}")
    print("Safety notes:")
    for item in tool.safety_notes:
        print(f"- {item}")


@transaction
def plan_tool(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    plan = ToolPlanner().plan(engagement, args.tool_name, args.objective)
    engagement.audit_log.append(
        AuditEvent.create(
            "plan-tool",
            engagement.operator,
            tool_name=args.tool_name,
            objective=args.objective,
        ).to_json()
    )
    save_engagement(args.workspace, engagement)
    print(f"Tool: {plan.tool.name}")
    print(f"Objective: {plan.objective}")
    print("Suggested steps:")
    for item in plan.suggested_steps:
        print(f"- {item}")
    print("Candidate commands:")
    for command in plan.candidate_commands or ["No command template; use the native UI/workflow."]:
        print(f"- {command}")
    print("Policy decisions:")
    for command, decision in plan.policy_decisions.items():
        print(f"- {decision}: {command}")
    print("Warnings:")
    for item in plan.warnings:
        print(f"- {item}")


def list_runbooks(args: argparse.Namespace) -> None:
    category = RunbookCategory(args.category) if args.category else None
    for runbook in RunbookRegistry().list(category=category):
        print(f"{runbook.name}\t{runbook.category.value}\t{runbook.summary}")


def inspect_runbook(args: argparse.Namespace) -> None:
    runbook = RunbookRegistry().get(args.runbook_name)
    print(f"Name: {runbook.name}")
    print(f"Category: {runbook.category.value}")
    print(f"Summary: {runbook.summary}")
    print("Authorization checks:")
    for item in runbook.authorization_checks:
        print(f"- {item}")
    print("Prerequisites:")
    for item in runbook.prerequisites:
        print(f"- {item}")
    print("Safe access steps:")
    for item in runbook.safe_access_steps:
        print(f"- {item}")
    print("Evidence to capture:")
    for item in runbook.evidence_to_capture:
        print(f"- {item}")
    print("Safety notes:")
    for item in runbook.safety_notes:
        print(f"- {item}")
    print("Common tools:")
    for item in runbook.common_tools or ["None recorded"]:
        print(f"- {item}")


def serve_ui(args: argparse.Namespace) -> None:
    from redteam_ai_toolkit.web import run_server

    run_server(args.workspace, args.host, args.port)


def show_policy(_: argparse.Namespace) -> None:
    policy = CommandSafetyPolicy()
    print("Blocked terms:")
    for term in sorted(policy.blocked_terms):
        print(f"- {term}")
    print("Caution terms:")
    for term in sorted(policy.caution_terms):
        print(f"- {term}")


def _parse_header(raw: str) -> tuple[str, str]:
    name, sep, value = raw.partition(":")
    if not sep:
        raise ValueError(f"Header '{raw}' must be in 'Name: value' form.")
    return name.strip(), value.strip()


def traffic_search(args: argparse.Namespace) -> None:
    with TrafficStore(args.workspace) as store:
        rows = store.search(host=args.host, contains=args.contains,
                            body_contains=args.body, limit=args.limit)
    for row in rows:
        print(f"{row['id']}  {row['status']}  {row['method']} {row['url']}")
    if not rows:
        print("No matching exchanges.")


def traffic_get(args: argparse.Namespace) -> None:
    with TrafficStore(args.workspace) as store:
        exchange = store.get(args.exchange_id)
    if exchange is None:
        raise ValueError(f"No exchange {args.exchange_id}.")
    print(json.dumps(exchange, indent=2))


def repeater_send_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    request = RepeaterRequest(
        method=args.method, url=args.url, headers=[_parse_header(item) for item in args.header],
        body=args.body, timeout=args.timeout, insecure=args.insecure,
    )
    result = repeater_send(args.workspace, engagement, request)
    with engagement_transaction(args.workspace) as live:
        live.audit_log.append(AuditEvent.create(
            "repeater-send", live.operator, url=args.url, method=args.method,
            status=result["status"], exchange_id=result["exchange_id"]).to_json())
    print(f"{result['status']} {result['reason']}  ({result['elapsed_ms']} ms)  exchange {result['exchange_id']}")
    for name, value in result["headers"]:
        print(f"{name}: {value}")


def diff_identity_command(args: argparse.Namespace) -> None:
    with TrafficStore(args.workspace) as store:
        baseline = store.get(args.baseline_id)
        comparison = store.get(args.comparison_id)
    if baseline is None or comparison is None:
        raise ValueError("Both exchange ids must exist in the traffic store.")
    result = diff_compare(baseline, comparison)
    print(f"Verdict: {result.verdict}")
    print(f"Endpoint: {result.endpoint}")
    print(result.reason)


def oast_mint(args: argparse.Namespace) -> None:
    store = OastStore(args.workspace)
    try:
        minted = store.mint(args.label, ttl_minutes=args.ttl)
    finally:
        store.close()
    print(f"token: {minted['token']}  (ttl {minted['ttl_minutes']} min)")
    print("Plant the callback URL from a running listener (oast-serve) into the payload.")


def oast_poll(args: argparse.Namespace) -> None:
    store = OastStore(args.workspace)
    try:
        result = store.poll(args.token, after_id=args.after, limit=args.limit)
    finally:
        store.close()
    for hit in result["interactions"]:
        print(f"#{hit['id']}  {hit['method']} {hit['path']}  from {hit['peer']}")
    print(f"next_after_id: {result['next_after_id']}")


def oast_serve(args: argparse.Namespace) -> None:
    store = OastStore(args.workspace)
    server = OastServer(store, host=args.host, port=args.port, public_url=args.public_url)
    server.start()
    print(f"OAST listener on {args.host}:{server.port}")
    print(f"Callback base: {server.public_url or f'http://127.0.0.1:{server.port}'}/t/<token>")
    print("Press Ctrl+C to stop.")
    try:
        import time
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        store.close()


@transaction
def notify_add_channel(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    if any(channel.name == args.name for channel in engagement.notification_channels):
        raise ValueError(f"A channel named {args.name} already exists.")
    channel = NotificationChannel(
        name=args.name, kind=args.kind, min_severity=args.min_severity, url=args.url,
        token_env=args.token_env, smtp_host=args.smtp_host, smtp_port=args.smtp_port,
        smtp_user=args.smtp_user, password_env=args.password_env, mail_from=args.mail_from,
        mail_to=list(args.mail_to), allow_local=args.allow_local,
    )
    engagement.notification_channels.append(channel)
    engagement.audit_log.append(AuditEvent.create(
        "notify-add-channel", engagement.operator, name=channel.name, kind=channel.kind).to_json())
    save_engagement(args.workspace, engagement)
    print(f"Added {channel.kind} channel: {channel.name}")


def notify_list(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    if not engagement.notification_channels:
        print("No notification channels.")
        return
    for channel in engagement.notification_channels:
        target = channel.url or ", ".join(channel.mail_to)
        state = "on" if channel.enabled else "off"
        print(f"{channel.name}  [{channel.kind}, {state}, >= {channel.min_severity}]  {target}")


@transaction
def notify_remove_channel(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    before = len(engagement.notification_channels)
    engagement.notification_channels = [c for c in engagement.notification_channels if c.name != args.name]
    if len(engagement.notification_channels) == before:
        raise ValueError(f"No channel named {args.name}.")
    engagement.audit_log.append(AuditEvent.create(
        "notify-remove-channel", engagement.operator, name=args.name).to_json())
    save_engagement(args.workspace, engagement)
    print(f"Removed channel: {args.name}")


def autonomy_status_command(args: argparse.Namespace) -> None:
    info = autonomy_status(args.workspace)
    state = "active" if info["active"] else "inactive"
    print(f"mode {info['mode']} ({state}); budget {info['used']}/{info['budget']}; "
          f"{info['pending']} run(s) pending; judge {'on' if info['judge_enabled'] else 'off'}")


def _mcp_audit_event(args: argparse.Namespace, action: str, **detail: object) -> None:
    with engagement_transaction(args.workspace) as engagement:
        engagement.audit_log.append(AuditEvent.create(action, engagement.operator, **detail).to_json())


def _mcp_admin(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "MCP access changes")


def mcp_enable_command(args: argparse.Namespace) -> None:
    _mcp_admin(args)
    mcp_server.set_enabled(args.workspace, True)
    _mcp_audit_event(args, "mcp-enable")
    print("The /mcp server is on. It answers only requests with a valid token.")


def mcp_disable_command(args: argparse.Namespace) -> None:
    _mcp_admin(args)
    mcp_server.set_enabled(args.workspace, False)
    _mcp_audit_event(args, "mcp-disable")
    print("The /mcp server is off.")


def mcp_sources_command(args: argparse.Namespace) -> None:
    _mcp_admin(args)
    config = mcp_server.set_sources(args.workspace, list(args.source))
    _mcp_audit_event(args, "mcp-sources", sources=config.allowed_sources)
    print("Allowed sources: " + (", ".join(config.allowed_sources) or "any"))


def mcp_token_create_command(args: argparse.Namespace) -> None:
    _mcp_admin(args)
    plaintext, token = mcp_server.create_token(args.workspace, args.name, args.scope, args.days)
    _mcp_audit_event(args, "mcp-create-token", name=token.name, scope=token.scope, token_id=token.id)
    print(f"Token {token.id} ({token.scope}, expires {token.expires_at or 'never'}). Copy it now; it is not shown again:")
    print(plaintext)


def mcp_token_list_command(args: argparse.Namespace) -> None:
    config = mcp_server.load_config(args.workspace)
    print(f"/mcp is {'on' if config.enabled else 'off'}; sources: {', '.join(config.allowed_sources) or 'any'}")
    for item in config.tokens:
        state = "revoked" if item.revoked else f"expires {item.expires_at or 'never'}"
        print(f"{item.id}  {item.name}  [{item.scope}, {state}]  last used {item.last_used or 'never'}")


def mcp_token_revoke_command(args: argparse.Namespace) -> None:
    _mcp_admin(args)
    mcp_server.revoke_token(args.workspace, args.token_id)
    _mcp_audit_event(args, "mcp-revoke-token", token_id=args.token_id)
    print(f"Revoked token {args.token_id}.")


def mcp_audit_command(args: argparse.Namespace) -> None:
    for entry in mcp_server.audit_tail(args.workspace, args.limit):
        print(f"{entry['at']}  {entry['token']}  {entry['tool']}  {'ok' if entry['ok'] else 'refused'}  {entry['remote']}")


def case_candidates_command(args: argparse.Namespace) -> None:
    found = cases.candidates(load_engagement(args.workspace), args.finding_id)
    print(f"{found['total']} candidate(s), {found['strong']} strong. These are hints; check the root cause before merging.")
    for item in found["candidates"]:
        where = f" (in {item['case_id']})" if item["case_id"] else ""
        print(f"{item['finding_id']}  {item['tier']} {item['score']}  {item['title']}{where}  [{', '.join(item['hit_reasons'])}]")


@transaction
def case_merge_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding case changes")
    case = cases.merge(engagement, args.findings, args.title, args.reason, actor=engagement.operator, at=utc_now())
    save_engagement(args.workspace, engagement)
    print(f"{case.id}: {len(case.member_ids)} findings, severity {case.severity}, version {case.version}"
          + ("; the unified report still needs writing" if case.report_version == 0 else ""))


@transaction
def case_review_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding case changes")
    verdicts = case_judge.review(engagement, args.finding_id, workspace_reviewer(args.workspace))
    if not verdicts:
        print("No candidates to review.")
        return
    for item in verdicts:
        print(f"{item.other_id}: {item.verdict}  {item.reason}")
        if item.verdict == "merged":
            print(f"  root cause: {item.root_cause_evidence}")
    if args.apply:
        touched = case_judge.apply(engagement, verdicts, actor=engagement.operator, at=utc_now())
        save_engagement(args.workspace, engagement)
        print("Merged into: " + (", ".join(touched) or "nothing"))
    elif any(item.verdict == "merged" for item in verdicts):
        print("Nothing was merged. Run again with --apply, or merge by hand with case-merge.")


@transaction
def case_unmerge_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding case changes")
    left = cases.unmerge(engagement, args.case_id, args.finding_id, args.reason, actor=engagement.operator)
    save_engagement(args.workspace, engagement)
    print(f"Removed {args.finding_id}; " + (f"{args.case_id} keeps {len(left.member_ids)} findings." if left else f"{args.case_id} was dissolved."))


def case_list_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    counts = cases.distinct_defects(engagement)
    print(f"{counts['reports']} report(s), {counts['defects']} distinct defect(s), {counts['cases']} case(s)")
    for case in engagement.finding_cases:
        note = "" if case.report_version else "  [report needed]"
        print(f"{case.id}  v{case.version}  {case.severity}  {case.title}  ({', '.join(case.member_ids)}){note}")


@transaction
def case_report_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding case changes")
    case = cases.update_report(
        engagement, args.case_id, report=args.file.read_text(encoding="utf-8-sig"), severity=args.severity,
        severity_reason=args.severity_reason, expected_version=args.version, actor=engagement.operator)
    save_engagement(args.workspace, engagement)
    print(f"{case.id} report saved at version {case.version}.")


def _ghidra_print(call: Any) -> None:
    try:
        print(json.dumps(call(), indent=2))
    except ghidra.GhidraError as exc:
        raise SystemExit(f"error: {exc}") from exc


def ghidra_status_command(args: argparse.Namespace) -> None:
    _ghidra_print(lambda: ghidra.status(args.workspace))


def ad_recon_command(args: argparse.Namespace) -> None:
    from redteam_ai_toolkit import ad_workflow

    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "Active Directory recon")
    result = ad_workflow.run(args.workspace, args.dns_server, args.domain, node_id=args.node,
                             posture=not args.no_posture, dns_port=args.dns_port)
    print(json.dumps(result["summary"], indent=2))


def ghidra_analyze_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "Ghidra uploads")
    _ghidra_print(lambda: ghidra.analyze(args.workspace, args.path))


def ghidra_job_command(args: argparse.Namespace) -> None:
    _ghidra_print(lambda: ghidra.job(args.workspace, args.job_id))


def ghidra_functions_command(args: argparse.Namespace) -> None:
    _ghidra_print(lambda: ghidra.functions(args.workspace, args.job_id, query=args.query, offset=args.offset, limit=args.limit))


def ghidra_decompile_command(args: argparse.Namespace) -> None:
    _ghidra_print(lambda: ghidra.decompile(args.workspace, args.job_id, args.address))


def ghidra_strings_command(args: argparse.Namespace) -> None:
    _ghidra_print(lambda: ghidra.strings(args.workspace, args.job_id, min_length=args.min_length, offset=args.offset, limit=args.limit))


def ghidra_surface_command(args: argparse.Namespace) -> None:
    _ghidra_print(lambda: ghidra.attack_surface(args.workspace, args.job_id, band=args.band, category=args.category,
                                                min_score=args.min_score, limit=args.limit))


def noise_status_command(args: argparse.Namespace) -> None:
    info = noise.status()
    if not info["enabled"]:
        print("The noise governor is off (NOISE_PROFILE=off). Unset it for the default, aggressive, or choose quiet or balanced.")
        return
    for key, value in info.items():
        print(f"{key}: {value}")


def finding_proof_command(args: argparse.Namespace) -> None:
    with engagement_transaction(args.workspace) as engagement:
        assert_admin(engagement.admin_authority, engagement.operator, "finding proof changes")
        retest.set_proof(engagement, args.finding_id, poc_exchange_id=args.poc_exchange,
                         control_exchange_id=args.control_exchange, poc_marker=args.marker)
    print(f"{args.finding_id} proof updated.")


def _print_retest(record: retest.FindingRetest) -> None:
    print(f"{record.id} {record.finding_id}: {record.verdict} ({record.method}). {record.summary}")


def retest_run_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding retests")
    _print_retest(retest.run(args.workspace, args.finding_id, notes=args.notes))


def retest_record_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    assert_admin(engagement.admin_authority, engagement.operator, "finding retests")
    _print_retest(retest.record_manual(args.workspace, args.finding_id, args.verdict, args.summary,
                                       args.evidence_file.read_text(encoding="utf-8"), notes=args.notes))


def retest_list_command(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    items = retest.for_finding(engagement, args.finding_id) if args.finding_id else engagement.finding_retests
    for record in items:
        _print_retest(record)
    if not items:
        print("No retests recorded.")


def model_status_command(args: argparse.Namespace) -> None:
    pool = shared_pool(str(args.workspace.resolve()), load_engagement(args.workspace).ai_settings)
    if not pool.members:
        print("No model is configured; the judge and planner stay off.")
        return
    for item in pool.status():
        print(f"{item['name']}  {item['state']}  failures {item['failures']}")


def autonomy_arm_command(args: argparse.Namespace) -> None:
    info = AutonomousController(args.workspace).arm()
    print(f"Budget refilled: {info['used']}/{info['budget']}")


def autonomy_run_command(args: argparse.Namespace) -> None:
    controller = controller_for(args.workspace, plan=args.plan)
    results = [controller.tick()] if args.once else controller.run(max_ticks=args.max_ticks, interval=args.interval)
    for number, result in enumerate(results, 1):
        print(f"pass {number}: {result.state}; approved {len(result.approved)}, held {len(result.held)}, "
              f"stopped {len(result.denied)}, refused {len(result.refused)}; budget {result.used}/{result.budget}")
        for item in result.held:
            print(f"  held {item['id']}: {item['reason']}")
        for item in result.refused:
            print(f"  refused {item.get('id') or item.get('tool')}: {item['reason']}")


@transaction
def intercept_add_rule(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    rule = InterceptRule(
        name=args.name, action=args.action, match_target=args.target,
        match_type="regex" if args.regex else "string", pattern=args.pattern,
        message=args.message, enabled=not args.disabled,
    )
    rules = [item for item in engagement.intercept_rules if item.name != rule.name] + [rule]
    check_rules(rules)
    engagement.intercept_rules = rules
    engagement.audit_log.append(AuditEvent.create(
        "intercept-save-rule", engagement.operator, name=rule.name, rule_action=rule.action).to_json())
    save_engagement(args.workspace, engagement)
    print(f"Saved {rule.action} rule: {rule.name}")


def intercept_list(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    if not engagement.intercept_rules:
        print("No intercept rules.")
        return
    for rule in engagement.intercept_rules:
        state = "on" if rule.enabled else "off"
        print(f"{rule.name}  [{rule.action}, {state}, {rule.match_target}, {rule.match_type}]  {rule.pattern}")


@transaction
def intercept_remove_rule(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    remaining = [item for item in engagement.intercept_rules if item.name != args.name]
    if len(remaining) == len(engagement.intercept_rules):
        raise ValueError(f"No rule named {args.name}.")
    engagement.intercept_rules = remaining
    engagement.audit_log.append(AuditEvent.create(
        "intercept-remove-rule", engagement.operator, name=args.name).to_json())
    save_engagement(args.workspace, engagement)
    print(f"Removed rule: {args.name}")


def intercept_test(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    options = dict(item.split("=", 1) for item in args.option if "=" in item)
    argv = [args.argv.split()] if args.argv else []
    decision = evaluate(engagement.intercept_rules, args.tool, args.run_action, options, argv)
    detail = f" ({decision.rule})" if decision.rule else ""
    print(f"{decision.action}{detail}" + (f": {decision.message}" if decision.message else ""))


def notify_test(args: argparse.Namespace) -> None:
    engagement = load_engagement(args.workspace)
    event = finding_event(engagement.name, {
        "id": "TEST-0001", "title": "Test notification", "severity": args.severity,
        "status": "Drafted", "summary": "A synthetic event to verify channel delivery."})
    results = dispatch(engagement.notification_channels, event)
    if not results:
        print("No channel admitted the test event (check enabled state and min severity).")
    for item in results:
        status = "ok" if item["ok"] else f"failed: {item.get('error', '')}"
        print(f"{item['channel']}: {status}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers: dict[str, Callable[[argparse.Namespace], int | None]] = {
        "init-engagement": init_engagement,
        "show-engagement": show_engagement,
        "add-asset": add_asset,
        "add-technique": add_technique,
        "forbid-action": forbid_action,
        "set-notes": set_notes,
        "allow-agent-item": allow_agent_item,
        "block-agent-item": block_agent_item,
        "remove-allowed-agent-item": remove_allowed_agent_item,
        "remove-blocked-agent-item": remove_blocked_agent_item,
        "set-environment": set_environment,
        "set-mode": set_mode,
        "set-admin": set_admin,
        "add-ollama": add_ollama,
        "list-ollama": list_ollama,
        "use-ollama": use_ollama,
        "check-ollama": check_ollama,
        "set-hosted-provider": set_hosted_provider,
        "set-ai-provider": set_ai_provider,
        "review-command": review_command,
        "add-evidence": add_evidence,
        "add-artifact": add_artifact,
        "draft-finding": add_finding,
        "set-finding-status": set_finding_status,
        "recommend-next-steps": recommend_next_steps,
        "explore": explore,
        "add-observation": add_observation,
        "add-inventory-asset": add_inventory_asset,
        "add-service": add_service,
        "add-endpoint": add_endpoint,
        "add-persona": add_persona,
        "add-discovery": add_discovery,
        "generate-tests": generate_tests,
        "list-test-cases": list_test_cases,
        "set-test-status": set_test_status,
        "profile-target": profile_target,
        "list-crypto-checks": list_crypto_checks,
        "inspect-crypto-check": inspect_crypto_check,
        "generate-crypto-review": generate_crypto_review,
        "list-attack-techniques": list_attack_techniques,
        "inspect-attack-technique": inspect_attack_technique,
        "suggest-attack-mapping": suggest_attack_mapping,
        "map-finding-attack": map_finding_attack,
        "list-owasp-categories": list_owasp_categories,
        "inspect-owasp-category": inspect_owasp_category,
        "suggest-owasp-mapping": suggest_owasp_mapping,
        "map-finding-owasp": map_finding_owasp,
        "list-policy-packs": list_policy_packs,
        "inspect-policy-pack": inspect_policy_pack,
        "apply-policy-pack": apply_policy_pack_command,
        "list-cis-controls": list_cis_controls,
        "inspect-cis-control": inspect_cis_control,
        "suggest-cis-mapping": suggest_cis_mapping,
        "map-finding-cis": map_finding_cis,
        "add-node": add_node,
        "list-nodes": list_nodes,
        "check-node": check_node,
        "setup": setup_node,
        "update-node": update_node,
        "remove-node": remove_node,
        "prepare": prepare_run,
        "start": start_run,
        "stop": stop_run,
        "sweep": run_sweep,
        "list-runs": list_runs,
        "show-run": show_run,
        "plan-execution": plan_execution,
        "list-approvals": list_approvals,
        "approve": approve_request,
        "deny": deny_request,
        "import-nmap": import_saved_output,
        "import-nuclei": import_saved_output,
        "import-ffuf": import_saved_output,
        "import-openapi": import_saved_output,
        "import-graphql": import_saved_output,
        "import-nessus": import_saved_output,
        "import-openvas": import_saved_output,
        "import-zeek": import_saved_output,
        "import-suricata": import_saved_output,
        "import-bloodhound": import_saved_output,
        "import-burp": import_saved_output,
        "import-prowler": import_saved_output,
        "import-sigma": import_saved_output,
        "set-lab-safety": set_lab_safety,
        "generate-report": generate_report,
        "list-scenarios": list_scenarios,
        "inspect-scenario": inspect_scenario,
        "seed-example": seed_example,
        "list-tools": list_tools,
        "inspect-tool": inspect_tool,
        "plan-tool": plan_tool,
        "list-runbooks": list_runbooks,
        "inspect-runbook": inspect_runbook,
        "serve-ui": serve_ui,
        "show-policy": show_policy,
        "traffic-search": traffic_search,
        "traffic-get": traffic_get,
        "repeater-send": repeater_send_command,
        "diff-identity": diff_identity_command,
        "oast-mint": oast_mint,
        "oast-poll": oast_poll,
        "oast-serve": oast_serve,
        "notify-add-channel": notify_add_channel,
        "notify-list": notify_list,
        "notify-remove-channel": notify_remove_channel,
        "notify-test": notify_test,
        "mcp-enable": mcp_enable_command,
        "mcp-disable": mcp_disable_command,
        "mcp-sources": mcp_sources_command,
        "mcp-token-create": mcp_token_create_command,
        "mcp-token-list": mcp_token_list_command,
        "mcp-token-revoke": mcp_token_revoke_command,
        "mcp-audit": mcp_audit_command,
        "case-candidates": case_candidates_command,
        "ad-recon": ad_recon_command,
        "ghidra-status": ghidra_status_command,
        "ghidra-analyze": ghidra_analyze_command,
        "ghidra-job": ghidra_job_command,
        "ghidra-functions": ghidra_functions_command,
        "ghidra-decompile": ghidra_decompile_command,
        "ghidra-strings": ghidra_strings_command,
        "ghidra-surface": ghidra_surface_command,
        "noise-status": noise_status_command,
        "finding-proof": finding_proof_command,
        "retest-run": retest_run_command,
        "retest-record": retest_record_command,
        "retest-list": retest_list_command,
        "case-merge": case_merge_command,
        "case-review": case_review_command,
        "case-unmerge": case_unmerge_command,
        "case-list": case_list_command,
        "case-report": case_report_command,
        "model-status": model_status_command,
        "autonomy-status": autonomy_status_command,
        "autonomy-arm": autonomy_arm_command,
        "autonomy-run": autonomy_run_command,
        "intercept-add-rule": intercept_add_rule,
        "intercept-list": intercept_list,
        "intercept-remove-rule": intercept_remove_rule,
        "intercept-test": intercept_test,
    }
    return handlers[args.command](args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
