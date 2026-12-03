"""Cloud posture tools (aws-cli, prowler, scoutsuite): read-only runs against one scoped AWS account.

Credentials never reach the console. A run names a profile that already exists in the
node's ~/.aws/config and an account that must match an `aws:` scope entry; every run
starts with `sts get-caller-identity`, and its check stops the run before any other step
unless the Account it answers is the scoped one. Publication uses the identity that check
returned and that step's stdout length as counted, both held in console memory.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable

from redteam_ai_toolkit.adapters.base import Adapter, Field, FieldKind, PublishContext, counted, outcome, severity_level
from redteam_ai_toolkit.adapters.imports import prowler_rating, publish_prowler
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.scope import Target, TargetKind
from redteam_ai_toolkit.tools import ToolCategory, ToolDefinition, ToolRisk

TOOLS = (
    ToolDefinition(
        name="aws-cli",
        category=ToolCategory.CLOUD,
        risk=ToolRisk.LOW_NOISE,
        summary="Makes one read-only describe or list call from a fixed menu in a scoped AWS account, with a profile configured on the node.",
        command_templates=["aws sts get-caller-identity", "aws ec2 describe-instances"],
        prerequisites=["Authorized cloud account in scope as aws:<account>", "Profile configured on the execution node"],
        evidence_outputs=["Account identity", "Resource inventory counts", "Configuration JSON"],
        safety_notes=["Read-only calls only; credentials stay in the node's AWS configuration."],
        actions=("run",),
    ),
    ToolDefinition(
        name="prowler",
        category=ToolCategory.CLOUD,
        risk=ToolRisk.LOW_NOISE,
        summary="Runs Prowler's read-only AWS checks against one scoped account with a profile configured on the node.",
        command_templates=["prowler aws --profile <profile> --region <regions> -M json-ocsf"],
        prerequisites=["Authorized cloud account in scope as aws:<account>", "Profile configured on the execution node"],
        evidence_outputs=["Cloud posture checks", "Compliance mappings", "Remediation metadata"],
        safety_notes=["Read-only checks with the node's profile; the account is verified before results are kept."],
        actions=("run", "import"),
    ),
    ToolDefinition(
        name="scoutsuite",
        category=ToolCategory.CLOUD,
        risk=ToolRisk.LOW_NOISE,
        summary="Collects one scoped AWS account's configuration read-only with ScoutSuite and counts the risky settings it flags.",
        command_templates=["scout aws --profile <profile> --regions <regions> --no-browser"],
        prerequisites=["Authorized cloud account in scope as aws:<account>", "Profile configured on the execution node"],
        evidence_outputs=["Posture findings by severity", "Service configuration review"],
        safety_notes=["Read-only collection with the node's profile; the account is verified before results are kept."],
        actions=("run",),
    ),
)
AWS = Binary("aws", ("--version",), r"aws-cli/2\.39\.6 ")
PROWLER = Binary("prowler", ("--version",), r"Prowler 5\.48\.0")
SCOUT = Binary("scout", ("--version",), r"(?i)scout.*5\.14\.0")

# label -> (service, operation, regional). Global services run once, in the first chosen region.
MENU: dict[str, tuple[str, str, bool]] = {
    "sts get-caller-identity": ("sts", "get-caller-identity", False),
    "iam get-account-summary": ("iam", "get-account-summary", False),
    "iam list-users": ("iam", "list-users", False),
    "iam list-roles": ("iam", "list-roles", False),
    "s3api list-buckets": ("s3api", "list-buckets", False),
    "ec2 describe-instances": ("ec2", "describe-instances", True),
    "ec2 describe-security-groups": ("ec2", "describe-security-groups", True),
    "ec2 describe-vpcs": ("ec2", "describe-vpcs", True),
    "rds describe-db-instances": ("rds", "describe-db-instances", True),
    "lambda list-functions": ("lambda", "list-functions", True),
    "cloudtrail describe-trails": ("cloudtrail", "describe-trails", True),
}
SEVERITIES = ("critical", "high", "medium", "low", "informational")
# ScoutSuite 5.14 writes <report-dir>/scoutsuite-results/scoutsuite_results_<report-name>.js (output/utils.py get_filename).
SCOUT_REPORT = "scout"
SCOUT_RESULTS = f"scoutsuite/scoutsuite-results/scoutsuite_results_{SCOUT_REPORT}.js"
SCOUT_CAP = 64 * 1024 * 1024
CLOUD_FIELDS = (
    Field("profile", FieldKind.AWS_PROFILE, "AWS profile on the node"),
    Field("account", FieldKind.AWS_ACCOUNT, "AWS account"),
    Field("regions", FieldKind.REGIONS, "Regions", default="us-east-1", maximum=4),
)

ACCESS_KEY_RE = re.compile(rb"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b")
SECRET_RE = re.compile(
    rb"""(?i)("?(?:aws_)?(?:session_?token|secret_?access_?key|secret_key)"?\s*[:=]\s*"?)[A-Za-z0-9/+=%._-]{8,}"""
)


def scrub(run_dir: Path) -> None:
    """Remove access key ids, session tokens and secret keys that a tool echoed into any output."""
    for path in run_dir.rglob("*"):
        if not path.is_file() or path.name == "run.json":
            continue
        data = path.read_bytes()
        cleaned = SECRET_RE.sub(rb"\1[redacted]", ACCESS_KEY_RE.sub(b"[redacted-access-key]", data))
        if cleaned != data:
            path.write_bytes(cleaned)


def documents(text: str) -> list[Any]:
    """The JSON documents written back to back, as when several steps share stdout.txt."""
    decoder, found, index = json.JSONDecoder(), [], 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text) or text[index] not in "{[":
            return found
        try:
            value, index = decoder.raw_decode(text, index)
        except ValueError:
            return found
        found.append(value)


def _aws(job: dict[str, Any], service: str, operation: str, region: str,
         check: Callable[[Path], Any] | None = None) -> ProcessSpec:
    # Bounded connect and read timeouts; the profile name is the only identity the command carries.
    args = (service, operation, "--output", "json", "--profile", job["options"]["profile"], "--region", region,
            "--no-cli-pager", "--cli-connect-timeout", "10", "--cli-read-timeout", "30")
    return ProcessSpec(args, binary=AWS, timeout=60, check=check)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # With a repeated key json keeps the last value and another reader the first; neither may decide the account.
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError("A JSON object repeats a key.")
    return dict(pairs)


def identity_answer(raw: bytes) -> dict[str, Any]:
    """The identity step's whole stdout as one JSON object; any text before, after or beside it fails."""
    try:
        value = json.loads(raw.decode("utf-8").strip(), object_pairs_hook=_unique_keys)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise ValueError("The identity call did not answer with exactly one JSON object; "
                         "the run stopped after the identity check.")
    return value


def _identity(job: dict[str, Any]) -> ProcessSpec:
    """The first step of every cloud run; its check stops the run unless the profile answers as the scoped account."""
    account = job["options"]["account"]

    def check(run_dir: Path) -> dict[str, Any]:
        # This step runs first in a run directory made fresh at prepare, and the console has confirmed stdout.txt is
        # as long as its reader counted, so the file holds exactly this step's output. The answer returned is kept.
        path = run_dir / "stdout.txt"
        identity = identity_answer(path.read_bytes() if path.is_file() else b"")
        if identity.get("Account") != account:
            raise ValueError("The profile resolves to a different account than the scoped one; "
                             "the run stopped after the identity check.")
        return identity

    return _aws(job, "sts", "get-caller-identity", job["options"]["regions"][0], check=check)


def _verify_identity(context: PublishContext) -> dict[str, Any]:
    """The identity the first step's check returned and that step's stdout length, as the console recorded them.

    Both come from memory carried from the step to publication; no file in the run directory is consulted.
    """
    first = context.steps[0] if context.steps else None
    identity = first.check if first is not None else None
    if not isinstance(identity, dict) or identity.get("Account") != context.options["account"]:
        raise ValueError("The verified identity is missing or names a different account than the scoped one; "
                         "results discarded.")
    return {"account": identity["Account"], "stdout_bytes": first.streams["stdout.txt"]}


def account_note(context: PublishContext, title: str, detail: str, tags: list[str]) -> None:
    # Anchored at the scoped account the identity check verified.
    context.note(title, detail, host=Target(TargetKind.AWS, context.options["account"]), source=f"{tags[0]}-run",
                 tags=tags)


def _aws_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    service, operation, regional = MENU[job["options"]["call"]]
    steps = [_identity(job)]
    if (service, operation) != ("sts", "get-caller-identity"):
        regions = job["options"]["regions"] if regional else job["options"]["regions"][:1]
        steps += [_aws(job, service, operation, region) for region in regions]
    return tuple(steps)


def _aws_parse(context: PublishContext) -> dict[str, Any]:
    checked = _verify_identity(context)
    # The inventory answers are what follows the identity step's output, as its reader counted it.
    answers = documents(context.add_file("stdout.txt").read_bytes()[checked["stdout_bytes"]:]
                        .decode("utf-8", errors="replace"))
    counts: list[dict[str, Any]] = []
    for document in answers:
        if isinstance(document, dict):
            counts.append({key: len(value) for key, value in document.items() if isinstance(value, list)}
                          or {"keys": len(document)})
    call = context.options["call"]
    account_note(context, f"AWS {call} in account {checked['account']}",
          f"Read-only inventory call {call}; item counts per response: {json.dumps(counts)}.", ["aws-cli", "cloud"])
    responses = len(answers)
    rating = outcome("grey", f"{call} in account {checked['account']} returned {counted(responses, 'response')}; "
                             "an inventory is not rated.")
    return {"account": checked["account"], "call": call, "responses": responses, "counts": counts, "outcome": rating}


def _prowler_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    severity = ("--severity", options["severity"]) if options.get("severity") else ()
    # -o . keeps the report in the run directory; -z keeps failed checks from exiting 3; --only-logs keeps stdout small.
    args = ("aws", "--profile", options["profile"], "--region", *options["regions"], "-M", "json-ocsf",
            "-o", ".", "-F", "prowler", "--no-banner", "--only-logs", "-z", *severity)
    return (_identity(job), ProcessSpec(args, binary=PROWLER, outputs=(Output("prowler.ocsf.json"),), timeout=1800))


def _prowler_parse(context: PublishContext) -> dict[str, Any]:
    checked = _verify_identity(context)
    path = context.run_dir / "prowler.ocsf.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    accounts = {str(((item.get("cloud") or {}).get("account") or {}).get("uid", "")) for item in records
                if isinstance(item, dict)} - {""}
    if accounts - {checked["account"]}:
        raise ValueError("Prowler reported findings for an account other than the scoped one; results discarded.")
    summary = publish_prowler(context, path)
    account = checked["account"]
    rating = prowler_rating(records, f"in account {account}")
    return {"account": account, "records": len(records), "import_summary": summary, "outcome": rating}


def _scout_processes(job: dict[str, Any]) -> tuple[ProcessSpec, ...]:
    options = job["options"]
    # A fixed --report-name makes the results file name independent of the profile, so it can be declared and fetched.
    args = ("aws", "--profile", options["profile"], "--regions", *options["regions"], "--report-dir", "scoutsuite",
            "--report-name", SCOUT_REPORT, "--no-browser", "--result-format", "json", "--max-rate", "10")
    # 200 means the scan finished with recorded errors.
    return (_identity(job), ProcessSpec(args, binary=SCOUT, outputs=(Output(SCOUT_RESULTS, cap=SCOUT_CAP),),
                                        timeout=1800, ok_exit_codes=frozenset({0, 200})))


def scout_results(text: str) -> dict[str, Any]:
    """ScoutSuite writes `scoutsuite_results =` and then the JSON; drop the prefix line."""
    body = text.split("=", 1)[1] if text.lstrip().startswith("scoutsuite_results") else text
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("Unexpected ScoutSuite results format.")
    return data


def _scout_parse(context: PublishContext) -> dict[str, Any]:
    checked = _verify_identity(context)
    # The declared output; publication already lists it among the run's files.
    path = context.run_dir / SCOUT_RESULTS
    if not path.is_file():
        raise ValueError("ScoutSuite wrote no results file.")
    results = scout_results(path.read_text(encoding="utf-8"))
    if str(results.get("account_id", "")) != checked["account"]:
        raise ValueError("ScoutSuite reported a different account than the scoped one; results discarded.")
    by_severity: dict[str, int] = {}
    by_service: dict[str, int] = {}
    for service, body in (results.get("services") or {}).items():
        for finding in ((body or {}).get("findings") or {}).values():
            flagged = int(finding.get("flagged_items") or 0)
            if flagged:
                level = str(finding.get("level", "unknown"))
                by_severity[level] = by_severity.get(level, 0) + 1
                by_service[service] = by_service.get(service, 0) + flagged
    account_note(context, f"ScoutSuite findings in account {checked['account']}",
          f"Findings with flagged items by severity: {json.dumps(by_severity, sort_keys=True)}.", ["scoutsuite", "cloud"])
    level = severity_level(by_severity)
    total = sum(by_severity.values())
    if not total:
        rating = outcome("green", f"ScoutSuite flagged nothing in account {checked['account']}.")
    else:
        worst = "danger" if "danger" in by_severity else "warning" if "warning" in by_severity else next(iter(by_severity))
        rating = outcome(level, f"{counted(total, 'ScoutSuite finding')} with flagged items in account "
                                f"{checked['account']}, the highest {worst}.")
    return {"account": checked["account"], "findings_by_severity": by_severity, "flagged_items_by_service": by_service,
            "outcome": rating}


ADAPTERS: tuple[Adapter, ...] = (
    Adapter("aws-cli", "run",
            fields=(*CLOUD_FIELDS, Field("call", FieldKind.CHOICE, "Inventory call", choices=tuple(MENU))),
            network=True, processes=_aws_processes, binaries=(AWS,), parse=_aws_parse, scrub=scrub),
    Adapter("prowler", "run",
            fields=(*CLOUD_FIELDS, Field("severity", FieldKind.CHOICE, "Severity filter", required=False,
                                         choices=SEVERITIES)),
            network=True, processes=_prowler_processes, binaries=(AWS, PROWLER), parse=_prowler_parse, scrub=scrub),
    Adapter("scoutsuite", "run", fields=CLOUD_FIELDS, network=True, processes=_scout_processes,
            binaries=(AWS, SCOUT), parse=_scout_parse, scrub=scrub),
)
