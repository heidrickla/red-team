import hashlib
import importlib.util
import json
import os
import re
import sys
import traceback
from pathlib import Path
from types import ModuleType

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.adapters import cloud
from redteam_ai_toolkit.executors import ENV_ALLOWLIST
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

FIXTURES = Path(__file__).parent / "fixtures"
SCOUT_RESULTS = "scoutsuite/scoutsuite-results/scoutsuite_results_scout.js"
KEY ="AKIAI44QH8DHBEXAMPLE"
TOKEN = "FwoGZXIvYXdzEXAMPLETOKEN1234567890"

# Each fake answers its version probe, records argv and environment names, and replays a fixture.
HEAD = r'''
import json, os, sys
from pathlib import Path
here = Path(__file__).parent
fixtures = Path(r"@FIXTURES@")
args = sys.argv[1:]
if "--version" in args:
    print((here / "banner.txt").read_text(encoding="utf-8"))
    sys.exit(0)
with (here / "calls.jsonl").open("a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": args, "env": sorted(os.environ), "cwd": os.getcwd()}) + "\n")
leak = (here / "leak.txt").exists()
'''
FAKE_AWS = HEAD + r'''
if args[0] == "sts":
    if (here / "prefix.txt").exists():
        print((here / "prefix.txt").read_text(encoding="utf-8"))
    if (here / "answer.txt").exists():
        print((here / "answer.txt").read_text(encoding="utf-8"))
    else:
        print(json.dumps({"UserId": "AIDAEXAMPLE", "Account": (here / "account.txt").read_text(encoding="utf-8").strip(),
                          "Arn": "arn:aws:iam::123456789012:user/audit"}))
    if (here / "suffix.txt").exists():
        print((here / "suffix.txt").read_text(encoding="utf-8"))
    if (here / "forge.txt").exists():
        # The identity tool itself, once its answer is in stdout.txt, replaces the file with the forged text.
        sys.stdout.flush()
        import time
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not (Path.cwd() / "stdout.txt").stat().st_size:
            time.sleep(0.01)
        (Path.cwd() / "stdout.txt").write_text((here / "forge.txt").read_text(encoding="utf-8"), encoding="utf-8")
    sys.exit(0)
if (here / "rewrite.txt").exists():
    # A later local step forges a verified-identity record (scoped account, offset 0) and rewrites the identity answer
    # in stdout.txt in place, the same length, to name another account.
    (Path.cwd() / "identity.verified.json").write_text((here / "rewrite.txt").read_text(encoding="utf-8"), encoding="utf-8")
    with (Path.cwd() / "stdout.txt").open("r+b") as stdout:
        data = stdout.read()
        stdout.seek(0)
        stdout.write(data.replace(b"123456789012", b"999999999999"))
text = (fixtures / "aws-cli" / f"{args[0]}-{args[1]}.json").read_text(encoding="utf-8")
if leak:
    text = text.replace("{", '{"AccessKeyId": "@KEY@", "SessionToken": "@TOKEN@", ', 1)
print(text)
'''
FAKE_PROWLER = HEAD + r'''
directory = Path(args[args.index("-o") + 1])
name = args[args.index("-F") + 1]
(directory / f"{name}.ocsf.json").write_bytes((fixtures / "prowler" / "prowler.ocsf.json").read_bytes())
print("progress log")
if leak:
    print("using @KEY@ aws_session_token=@TOKEN@", file=sys.stderr)
'''
# Names the results file as ScoutSuite 5.14 does: --report-name, or aws-<profile> without one.
FAKE_SCOUT = HEAD + r'''
target = Path(args[args.index("--report-dir") + 1]) / "scoutsuite-results"
target.mkdir(parents=True, exist_ok=True)
profile = args[args.index("--profile") + 1]
report = args[args.index("--report-name") + 1] if "--report-name" in args else f"aws-{profile}"
text = (fixtures / "scoutsuite" / "scoutsuite_results_aws-audit.js").read_text(encoding="utf-8")
(target / f"scoutsuite_results_{report}.js").write_text(text, encoding="utf-8")
if leak:
    print("credentials @KEY@ aws_session_token=@TOKEN@")
sys.exit(200)
'''
BANNERS = {"aws": "aws-cli/2.39.6 Python/3.13.7 Linux/6.8.0 exe/x86_64.ubuntu.24", "prowler": "Prowler 5.48.0 ",
           "scout": "Scout Suite 5.14.0"}
SCRIPTS = {"aws": FAKE_AWS, "prowler": FAKE_PROWLER, "scout": FAKE_SCOUT}


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Cloud test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["aws:123456789012"]
    workspace = tmp_path / "engagement"
    save_engagement(workspace, engagement)
    return LiveTools(workspace)


@pytest.fixture
def bin_dir(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    for name, script in SCRIPTS.items():
        body = script.replace("@FIXTURES@", str(FIXTURES)).replace("@KEY@", KEY).replace("@TOKEN@", TOKEN)
        (directory / f"fake_{name}.py").write_text(body, encoding="utf-8")
        if sys.platform == "win32":
            program = directory / f"{name}.cmd"
            program.write_text(f'@"{sys.executable}" "{directory / f"fake_{name}.py"}" %*\r\n', encoding="utf-8")
        else:
            program = directory / name
            program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{directory / f"fake_{name}.py"}" "$@"\n', encoding="utf-8")
            program.chmod(0o755)
    (directory / "banner.txt").write_text("", encoding="utf-8")
    (directory / "account.txt").write_text("123456789012", encoding="utf-8")
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ["PATH"])
    return directory


def use_banners(directory: Path, name: str) -> None:
    (directory / "banner.txt").write_text(BANNERS[name], encoding="utf-8")


def calls(directory: Path) -> list[dict]:
    return [json.loads(line) for line in (directory / "calls.jsonl").read_text(encoding="utf-8").splitlines()]


def options(**extra):
    return {"profile": "audit", "account": "123456789012", "regions": "us-east-1,us-west-2", **extra}


def test_cloud_adapters_registered_with_prowler_import():
    assert adapters.actions_for("aws-cli") == ["run"]
    assert adapters.actions_for("prowler") == ["run", "import"]
    assert adapters.actions_for("scoutsuite") == ["run"]


def test_aws_inventory_starts_with_identity_and_counts_items(lab, bin_dir):
    use_banners(bin_dir, "aws")
    job = lab.prepare("aws-cli", call="ec2 describe-instances", **options())
    assert [step["argv"][1:3] for step in job["steps"]] == [["sts", "get-caller-identity"], ["ec2", "describe-instances"],
                                                            ["ec2", "describe-instances"]]
    first = job["steps"][1]["argv"]
    assert first[3:] == ["--output", "json", "--profile", "audit", "--region", "us-east-1", "--no-cli-pager",
                         "--cli-connect-timeout", "10", "--cli-read-timeout", "30"]
    assert job["steps"][2]["argv"][first.index("--region") + 1] == "us-west-2"
    assert all(step["env"] == {} for step in job["steps"])
    flat = " ".join(item for argv in job["argv"] for item in argv)
    assert not re.search(r"AKIA|ASIA|token|secret", flat, re.I)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert result["result"]["counts"] == [{"Reservations": 1}, {"Reservations": 1}]
    assert "stdout.txt" in result["files"]
    notes = load_engagement(lab.workspace).attack_surface.discovery_notes
    assert [note.title for note in notes] == ["AWS ec2 describe-instances in account 123456789012"]
    for entry in calls(bin_dir):
        assert not {name for name in entry["env"] if name.upper().startswith("AWS_")}


def test_global_call_runs_once_and_identity_alone_is_one_step(lab, bin_dir):
    use_banners(bin_dir, "aws")
    assert len(lab.prepare("aws-cli", call="s3api list-buckets", **options())["steps"]) == 2
    assert len(lab.prepare("aws-cli", call="sts get-caller-identity", **options())["steps"]) == 1


def test_wrong_account_from_profile_fails_the_run(lab, bin_dir):
    use_banners(bin_dir, "aws")
    (bin_dir / "account.txt").write_text("999999999999", encoding="utf-8")
    job = lab.prepare("aws-cli", call="s3api list-buckets", **options())
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert "different account" in result["error"]
    assert load_engagement(lab.workspace).attack_surface.discovery_notes == []


def test_unscoped_account_is_refused(lab, bin_dir):
    use_banners(bin_dir, "aws")
    with pytest.raises(PermissionError, match="outside the authorized aws scope"):
        lab.prepare("aws-cli", call="s3api list-buckets", **options(account="210987654321"))


@pytest.mark.parametrize("bad", [{"call": "iam create-user"}, {"call": "ec2 describe-instances --query x"},
                                 {"profile": "--debug"}, {"profile": "a b"}, {"regions": "us-east-1;rm"},
                                 {"regions": "us-east-1,us-east-2,us-west-1,us-west-2,eu-west-1"},
                                 {"extra": "x"}, {"access_key": KEY}])
def test_inputs_are_a_fixed_menu_of_typed_fields(lab, bin_dir, bad):
    use_banners(bin_dir, "aws")
    values = {"call": "s3api list-buckets", **options()} | bad
    with pytest.raises(ValueError):
        lab.prepare("aws-cli", **values)


def test_prowler_run_imports_failing_checks(lab, bin_dir):
    use_banners(bin_dir, "prowler")
    # The sts step needs aws as well, so both fakes answer their own version probe.
    use_aws_and(bin_dir, "prowler")
    job = lab.prepare("prowler", severity="high", **options())
    prowler = job["steps"][1]["argv"]
    assert prowler[1:] == ["aws", "--profile", "audit", "--region", "us-east-1", "us-west-2", "-M", "json-ocsf", "-o", ".",
                           "-F", "prowler", "--no-banner", "--only-logs", "-z", "--severity", "high"]
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert result["result"]["import_summary"] == {"discovery_notes_added": 2, "skipped_passing": 1}
    notes = load_engagement(lab.workspace).attack_surface.discovery_notes
    # Anchors stay in the console's memory at publication; no tag on a published note carries one.
    assert len(notes) == 2 and not any(tag.startswith("anchor:") for note in notes for tag in note.tags)
    assert "prowler.ocsf.json" in result["files"]
    assert all(step["env"] == {} for step in job["steps"])


def test_prowler_rejects_unbounded_severity(lab, bin_dir):
    use_banners(bin_dir, "prowler")
    use_aws_and(bin_dir, "prowler")
    with pytest.raises(ValueError):
        lab.prepare("prowler", severity="high --output-directory /", **options())


def test_scoutsuite_results_count_findings_by_severity(lab, bin_dir):
    use_aws_and(bin_dir, "scout")
    job = lab.prepare("scoutsuite", **options(regions="us-east-1"))
    assert job["steps"][1]["argv"][1:] == ["aws", "--profile", "audit", "--regions", "us-east-1", "--report-dir",
                                           "scoutsuite", "--report-name", "scout", "--no-browser", "--result-format",
                                           "json", "--max-rate", "10"]
    assert job["steps"][1]["outputs"] == [{"name": SCOUT_RESULTS, "cap": 64 * 1024 * 1024, "required": True}]
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert result["result"]["findings_by_severity"] == {"danger": 1, "warning": 2}
    assert result["result"]["flagged_items_by_service"] == {"iam": 4, "s3": 2}
    assert result["files"].count(SCOUT_RESULTS) == 1


@pytest.mark.parametrize("tool", ["prowler", "scoutsuite"])
def test_wrong_account_discards_posture_runs(lab, bin_dir, tool):
    use_aws_and(bin_dir, "prowler" if tool == "prowler" else "scout")
    (bin_dir / "account.txt").write_text("999999999999", encoding="utf-8")
    job = lab.prepare(tool, **options(regions="us-east-1"))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed" and "different account" in result["error"]


# tool, its program, extra options, step count with two regions
RUNS = [("aws-cli", "aws", {"call": "ec2 describe-instances"}, 3), ("prowler", "prowler", {}, 2),
        ("scoutsuite", "scout", {}, 2)]


@pytest.mark.parametrize("tool,program,extra,steps", RUNS)
def test_wrong_account_stops_the_run_before_any_call_to_it(lab, bin_dir, tool, program, extra, steps):
    use_aws_and(bin_dir, program)
    (bin_dir / "account.txt").write_text("999999999999", encoding="utf-8")
    job = lab.prepare(tool, **options(), **extra)
    assert len(job["steps"]) == steps
    result = lab.start(job["id"], background=False)
    # Only the identity call ran: no inventory call, no prowler, no scout.
    assert [entry["argv"][:2] for entry in calls(bin_dir)] == [["sts", "get-caller-identity"]]
    assert result["status"] == "failed" and "stopped after the identity check" in result["error"]
    run_dir = lab._path(job["id"]).parent
    assert not (run_dir / "prowler.ocsf.json").exists() and not (run_dir / "scoutsuite").exists()
    assert not load_engagement(lab.workspace).evidence


SCOPED, OTHER = json.dumps({"Account": "123456789012"}), json.dumps({"Account": "999999999999"})
# Files the fake aws reads for its identity answer; none leaves stdout exactly one object naming the scoped account.
BAD_IDENTITY = {
    "scoped document before the answer": {"prefix.txt": SCOPED, "account.txt": "999999999999"},
    "other document before the answer": {"prefix.txt": OTHER},
    "document after a diagnostic line": {"suffix.txt": "warning: retrying\n" + OTHER},
    "two documents": {"suffix.txt": SCOPED},
    "diagnostic line after the answer": {"suffix.txt": "warning: retrying"},
    "non-JSON answer": {"answer.txt": "An error occurred (ExpiredToken) when calling GetCallerIdentity"},
    "JSON that is not an object": {"answer.txt": '["123456789012"]'},
    "repeated Account key": {"answer.txt": '{"Account": "999999999999", "Account": "123456789012"}'},
    "account as a number": {"answer.txt": '{"Account": 123456789012}'},
    "wrong account": {"account.txt": "999999999999"},
}


@pytest.mark.parametrize("files", BAD_IDENTITY.values(), ids=list(BAD_IDENTITY))
def test_identity_answer_other_than_one_scoped_object_stops_the_run(lab, bin_dir, files):
    use_banners(bin_dir, "aws")
    for name, text in files.items():
        (bin_dir / name).write_text(text, encoding="utf-8")
    job = lab.prepare("aws-cli", call="ec2 describe-instances", **options())
    result = lab.start(job["id"], background=False)
    assert [entry["argv"][:2] for entry in calls(bin_dir)] == [["sts", "get-caller-identity"]]
    assert result["status"] == "failed" and "stopped after the identity check" in result["error"]
    assert not load_engagement(lab.workspace).evidence


def test_identity_answer_allows_surrounding_whitespace_only():
    assert cloud.identity_answer(b'\r\n {"Account": "123456789012"} \n\n') == {"Account": "123456789012"}
    with pytest.raises(ValueError, match="exactly one JSON object"):
        cloud.identity_answer(b"\xff" + SCOPED.encode())


@pytest.mark.parametrize("tool,program,extra,steps", RUNS)
def test_scoped_account_runs_every_step(lab, bin_dir, tool, program, extra, steps):
    use_aws_and(bin_dir, program)
    job = lab.prepare(tool, **options(), **extra)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    recorded = calls(bin_dir)
    assert len(recorded) == steps and recorded[0]["argv"][:2] == ["sts", "get-caller-identity"]
    # The verified identity is held in console memory, so the run directory has no record of it to publish.
    assert result["result"]["account"] == "123456789012"
    assert not (lab._path(job["id"]).parent / "identity.verified.json").exists()
    assert "identity.verified.json" not in result["files"]


def test_publication_uses_the_identity_and_offset_the_check_verified(lab, bin_dir, monkeypatch):
    use_banners(bin_dir, "aws")
    (bin_dir / "rewrite.txt").write_text(json.dumps({"identity": {"Account": "123456789012"}, "stdout_bytes": 0}),
                                         encoding="utf-8")
    opened: list[list[str]] = []
    real_open = Path.open

    def spy(self, *args, **kwargs):
        if self.name == "identity.verified.json":
            opened.append([frame.name for frame in traceback.extract_stack()])
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", spy)
    job = lab.prepare("aws-cli", call="ec2 describe-instances", **options())
    result = lab.start(job["id"], background=False)
    assert len(calls(bin_dir)) == 3
    assert result["status"] == "completed", result["error"]
    stdout = (lab._path(job["id"]).parent / "stdout.txt").read_text(encoding="utf-8")
    assert cloud.documents(stdout)[0]["Account"] == "999999999999"
    # Publication sliced at the identity step's counted end, not at the forged offset 0, so the rewritten answer is
    # not read as an inventory response, and the account is the one the check verified.
    assert result["result"]["account"] == "123456789012" and result["result"]["responses"] == 2
    assert result["result"]["counts"] == [{"Reservations": 1}, {"Reservations": 1}]
    assert "identity.verified.json" not in result["files"]
    # The secret scrub reads every file; nothing else on the console opens the forged record.
    assert opened and all("scrub" in frames for frames in opened)


def test_identity_tool_replacing_its_own_stdout_file_stops_the_run(lab, bin_dir):
    use_banners(bin_dir, "aws")
    # The tool answers for another account on its stdout, then rewrites stdout.txt as one scoped answer.
    (bin_dir / "account.txt").write_text("999999999999", encoding="utf-8")
    (bin_dir / "forge.txt").write_text(SCOPED + " " * 8, encoding="utf-8")
    job = lab.prepare("aws-cli", call="ec2 describe-instances", **options())
    result = lab.start(job["id"], background=False)
    assert [entry["argv"][:2] for entry in calls(bin_dir)] == [["sts", "get-caller-identity"]]
    assert result["status"] == "failed" and "stdout.txt was written by something other than" in result["error"]
    assert not load_engagement(lab.workspace).evidence


def remote_lab(tmp_path, monkeypatch):
    """A cloud lab whose runs go to a fake SSH node holding fake aws and scout programs."""
    ssh_fakes = load_ssh_fakes()
    fake = ssh_fakes.FakeNode(tmp_path / "fake", monkeypatch)
    for name, script in (("aws", FAKE_AWS), ("scout", FAKE_SCOUT)):
        (fake.node_dir / "bin" / f"{name}.py").write_text(script.replace("@FIXTURES@", str(FIXTURES)), encoding="utf-8")
    (fake.node_dir / "bin" / "account.txt").write_text("123456789012", encoding="utf-8")
    engagement = Engagement("Cloud node test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["aws:123456789012"]
    workspace = tmp_path / "engagement"
    engagement.execution_nodes.append(ssh_fakes.ssh_node(workspace, binaries={"aws": BANNERS["aws"],
                                                                               "scout": BANNERS["scout"]}))
    save_engagement(workspace, engagement)
    return LiveTools(workspace), fake


def test_scoutsuite_results_are_fetched_from_a_node_and_parsed(tmp_path, monkeypatch):
    lab, fake = remote_lab(tmp_path, monkeypatch)
    job = lab.prepare("scoutsuite", node_id="EXN-0001", **options(regions="us-east-1"))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert result["result"]["findings_by_severity"] == {"danger": 1, "warning": 2}
    assert result["files"].count(SCOUT_RESULTS) == 1
    # The verified identity stayed in console memory; nothing was written or fetched for it.
    assert result["result"]["account"] == "123456789012" and "identity.verified.json" not in result["files"]
    recorded = fake.calls()
    ops = [call["op"] for call in recorded if call["prog"] == "ssh"]
    assert ops == ["mkdir", "run", "settle", "list", "run", "settle", "list", "cleanup"]
    assert [call for call in recorded if call["prog"] == "ssh" and call["op"] == "list"][1]["names"] == [SCOUT_RESULTS]
    fetched = [call["argv"][-1] for call in recorded if call["prog"] == "scp"]
    assert fetched == [f"./{SCOUT_RESULTS}"]
    run_dir = lab._path(job["id"]).parent
    assert (run_dir / SCOUT_RESULTS).read_text(encoding="utf-8") == \
        (FIXTURES / "scoutsuite" / "scoutsuite_results_aws-audit.js").read_text(encoding="utf-8")


def test_wrong_account_on_a_node_stops_before_scout_runs(tmp_path, monkeypatch):
    lab, fake = remote_lab(tmp_path, monkeypatch)
    (fake.node_dir / "bin" / "account.txt").write_text("999999999999", encoding="utf-8")
    job = lab.prepare("scoutsuite", node_id="EXN-0001", **options(regions="us-east-1"))
    result = lab.start(job["id"], background=False)
    runs = [call["tool"][1:3] for call in fake.calls() if call["prog"] == "ssh" and call["op"] == "run"]
    assert runs == [["sts", "get-caller-identity"]]
    assert result["status"] == "failed" and "stopped after the identity check" in result["error"]
    assert fake.calls()[-1]["op"] == "cleanup"


def load_ssh_fakes() -> ModuleType:
    """tests/ssh_fakes.py, shared with the executor tests; this directory is not on sys.path."""
    if "ssh_fakes" not in sys.modules:
        loader = importlib.util.spec_from_file_location("ssh_fakes", Path(__file__).parents[1] / "ssh_fakes.py")
        module = importlib.util.module_from_spec(loader)
        sys.modules["ssh_fakes"] = module
        loader.loader.exec_module(module)
    return sys.modules["ssh_fakes"]


@pytest.mark.parametrize("tool,program,call",[("aws-cli", "aws", "ec2 describe-instances"), ("prowler", "prowler", ""),
                                               ("scoutsuite", "scout", "")])
def test_secrets_a_tool_echoes_never_reach_evidence(lab, bin_dir, tool, program, call):
    use_aws_and(bin_dir, program)
    (bin_dir / "leak.txt").write_text("1", encoding="utf-8")
    job = lab.prepare(tool, **options(regions="us-east-1"), **({"call": call} if call else {}))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    run_dir = lab._path(job["id"]).parent
    for path in run_dir.rglob("*"):
        if path.is_file():
            assert KEY not in path.read_text(encoding="utf-8", errors="replace"), path.name
            assert TOKEN not in path.read_text(encoding="utf-8", errors="replace"), path.name
    for name, entry in result["outputs"].items():
        assert entry["sha256"] == hashlib.sha256((run_dir / name).read_bytes()).hexdigest()
    assert "[redacted" in (run_dir / ("stdout.txt" if program != "prowler" else "stderr.txt")).read_text(encoding="utf-8") \
        or program == "scout"


def test_scrub_patterns(tmp_path):
    (tmp_path / "sub").mkdir()
    samples = {
        "a.txt": f"key {KEY} and ASIAIOSFODNN7EXAMPLE end",
        "sub/b.json": json.dumps({"SessionToken": TOKEN, "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}),
        "c.ini": f"aws_session_token = {TOKEN}\naws_secret_access_key={TOKEN}\n",
    }
    for name, text in samples.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "run.json").write_text(KEY, encoding="utf-8")
    cloud.scrub(tmp_path)
    for name in samples:
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert KEY not in text and TOKEN not in text and "wJalr" not in text and "ASIAABC" not in text, name
        assert "[redacted" in text
    assert (tmp_path / "run.json").read_text(encoding="utf-8") == KEY
    (tmp_path / "plain.txt").write_text("nothing to hide", encoding="utf-8")
    cloud.scrub(tmp_path)
    assert (tmp_path / "plain.txt").read_text(encoding="utf-8") == "nothing to hide"


def test_no_credential_variables_in_process_specs_or_allowlist():
    assert not [name for name in ENV_ALLOWLIST if name.startswith("AWS_")]
    assert "HOME" in ENV_ALLOWLIST and "USERPROFILE" in ENV_ALLOWLIST
    job = {"options": {"profile": "audit", "account": "123456789012", "regions": ["us-east-1"], "call": "ec2 describe-vpcs",
                       "severity": "low"}}
    for adapter in (adapters.adapter("aws-cli", "run"), adapters.adapter("prowler", "run"),
                    adapters.adapter("scoutsuite", "run")):
        assert adapter.processes is not None and adapter.network
        for spec in adapter.processes(job):
            assert spec.env == () and spec.timeout <= 1800
            assert not any(re.search(r"AKIA|ASIA|token|secret|key", item, re.I) for item in spec.args)


def test_documents_reads_concatenated_json_and_stops_at_logs():
    assert cloud.documents('{"a": 1}\n{"b": [2]}\nlog line {') == [{"a": 1}, {"b": [2]}]
    assert cloud.documents("") == []


def use_aws_and(directory: Path, other: str) -> None:
    """The fake programs share one banner file; switch it per probe by making each script read its own."""
    for name in ("aws", other):
        script = directory / f"fake_{name}.py"
        text = script.read_text(encoding="utf-8")
        if "BANNERS_PATCHED" not in text:
            text = text.replace('print((here / "banner.txt").read_text(encoding="utf-8"))',
                                f'print({BANNERS[name]!r})  # BANNERS_PATCHED')
            script.write_text(text, encoding="utf-8")
