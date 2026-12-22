"""Setting up a node against a fake machine: the real remote scripts run in sh, with its sudo, bash and login faked."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from ssh_fakes import HOST_KEY, manifest_fixture, ssh_node
from test_console_session import call, console

from redteam_ai_toolkit import execution_nodes, executors, node_admin, node_setup
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.execution_nodes import NodeStatus
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the fake machine's scripts need a POSIX sh")

PASSWORD = "Tr0ub4dor & 'three' $HOME"
ADDRESS = "192.0.2.10"

FAKE_SSH = r'''
import json, os, shlex, subprocess, sys
from pathlib import Path
machine = Path(__file__).parent
settings = json.loads((machine / "settings.json").read_text())
argv = sys.argv[1:]
with (machine / "calls.jsonl").open("a") as handle:
    handle.write(json.dumps({"argv": argv, "env": dict(os.environ)}) + "\n")
def refuse():
    sys.exit(print(f"tester@192.0.2.10: Permission denied ({settings['methods']}).", file=sys.stderr) or 255)
if settings["down"]:
    sys.exit(print("ssh: connect to host 192.0.2.10 port 22: Connection refused", file=sys.stderr) or 255)
known = next(item for item in argv if item.startswith("UserKnownHostsFile=")).split("=", 1)[1].strip('"')
if "StrictHostKeyChecking=accept-new" in argv:
    Path(known).write_text(f"192.0.2.10 {settings['host_key']}\n")
    refuse()
if settings["host_key"] not in Path(known).read_text():
    sys.exit(print("Host key verification failed.", file=sys.stderr) or 255)
if "BatchMode=no" in argv[:4]:
    answer = subprocess.run([os.environ["SSH_ASKPASS"], "password: "], capture_output=True, text=True).stdout
    again = subprocess.run([os.environ["SSH_ASKPASS"], "password: "], capture_output=True, text=True)
    (machine / "asked_twice").write_text(again.stdout)
    if "password" not in settings["methods"] or answer != settings["password"] + "\n":
        refuse()
else:
    public = Path(argv[argv.index("-i") + 1] + ".pub")
    keys = machine / ".ssh" / "authorized_keys"
    if not (settings["keys_work"] and public.is_file() and keys.is_file() and public.read_text().strip() in keys.read_text().splitlines()):
        refuse()
script = shlex.split(argv[-1])[2]
if "@@" in script:
    for line in script.splitlines():
        if line.startswith("printf "):
            marker = shlex.split(line)[2]
            print("\n" + marker)
            print(settings["probe"].get(marker.split(" ", 1)[1] if " " in marker else "", ""))
    sys.exit(0)
script = script.replace("/etc/os-release", str(machine / "os-release")).replace("/run/lock/", f"{machine}/")
if "provision.sh" in script and settings["cut"]:
    sys.exit(print("Installing nmap 7.94 (1 of 2)") or 255)
env = {"HOME": str(machine), "PATH": f"{machine}/bin:/usr/bin:/bin", "MACHINE": str(machine)}
code = subprocess.run(["/bin/sh", "-c", script], env=env).returncode
if "provision.sh" in script and settings["bad_close"]:
    sys.exit(print("close - IO is still pending on closed socket.", file=sys.stderr) or 1)
sys.exit(code)
'''

# sudo that reads one line of standard input, as `sudo -S` does, and runs what follows its options.
FAKE_SUDO = r'''#!/bin/sh
IFS= read -r typed
[ "$typed" = "$(cat "$MACHINE/sudo_password")" ] || { echo "Sorry, try again." >&2; exit 1; }
[ ! -e "$MACHINE/not_sudoer" ] || { echo "tester is not in the sudoers file." >&2; exit 1; }
while [ "$1" != true ] && [ "$1" != sh ]; do shift; done
exec "$@"
'''


class Machine:
    def __init__(self, folder: Path, probe: dict[str, str]) -> None:
        self.folder = folder
        (folder / "bin").mkdir(parents=True)
        (folder / "ssh.py").write_text(FAKE_SSH)
        (folder / "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\n')
        (folder / "sudo_password").write_text(PASSWORD)
        self.program("sudo", FAKE_SUDO)
        self.program("dpkg", "#!/bin/sh\necho amd64\n")
        self.program("df", "#!/bin/sh\necho header\necho /dev/vda1 0 0 99999999 0 /\n")
        # Stands in for `bash provision.sh`, so no test ever runs the real provisioner on this host.
        self.program("bash", '#!/bin/sh\nls provision.sh node_tools.py tools/nmap.toml > "$MACHINE/copied" && '
                             'pwd > "$MACHINE/ran_in" && cat > "$MACHINE/leftover_stdin" && exec sh "$MACHINE/provision"\n')
        self.provision("echo 'Installing nmap 7.94 (1 of 2)' >&2")
        self.settings = {"methods": "publickey,password", "host_key": HOST_KEY, "password": PASSWORD, "keys_work": True,
                         "down": False, "cut": False, "bad_close": False, "probe": probe}
        self.set()

    def program(self, name: str, body: str) -> None:
        path = self.folder / "bin" / name
        path.write_text(body)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def provision(self, body: str) -> None:
        (self.folder / "provision").write_text(body + "\n")

    def set(self, **changes) -> None:
        self.settings |= changes
        (self.folder / "settings.json").write_text(json.dumps(self.settings))

    def keys(self) -> str:
        path = self.folder / ".ssh" / "authorized_keys"
        return path.read_text() if path.is_file() else ""


@pytest.fixture
def lab(tmp_path, monkeypatch):
    manifest, probe = manifest_fixture(tmp_path)
    monkeypatch.setattr(execution_nodes, "MANIFEST", manifest)
    machine = Machine(tmp_path / "machine", probe)
    real = executors.client
    monkeypatch.setattr(executors, "client",
                        lambda name: [sys.executable, str(machine.folder / "ssh.py")] if name == "ssh" else real(name))
    workspace = tmp_path / "engagement"
    save_engagement(workspace, Engagement(name="Lab", operator="avery"))
    return workspace, machine


def payload(**changes) -> dict:
    return {"address": ADDRESS, "port": 22, "username": "tester", "host_key": HOST_KEY, "name": "", **changes}


def set_up(workspace: Path, password: str = PASSWORD, **changes) -> tuple[dict, list]:
    seen: list = []
    result = node_setup.set_up(workspace, payload(**changes), password, lambda step, detail: seen.append((step, detail)))
    return result, seen


def files(folder: Path) -> list[str]:
    return sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file())


def test_a_machine_becomes_a_ready_node_and_the_password_stays_nowhere(lab):
    workspace, machine = lab
    (machine.folder / ".ssh").mkdir()
    (machine.folder / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA someone-else")  # no final newline
    result, seen = set_up(workspace)
    assert result["node"]["status"] == "ready" and result["result"]["ok"] and result["failed"] == []
    assert result["node"]["name"] == "node-01"
    assert (2, "Installing nmap 7.94 (1 of 2)") in seen and [step for step, _ in seen][-1] == 3
    others, ours = machine.keys().splitlines()
    assert others == "ssh-ed25519 AAAA someone-else" and ours.startswith("ssh-ed25519 ")
    assert (machine.folder / "copied").read_text().split() == ["node_tools.py", "provision.sh", "tools/nmap.toml"]
    assert not Path((machine.folder / "ran_in").read_text().strip()).exists()
    # sudo took the password line and the provisioner saw none of it; the helper answers only once.
    assert (machine.folder / "leftover_stdin").read_text() == "" and (machine.folder / "asked_twice").read_text() == ""
    assert PASSWORD not in (machine.folder / "calls.jsonl").read_text()
    assert json.dumps(PASSWORD)[1:-1] not in (machine.folder / "calls.jsonl").read_text()
    for path in workspace.rglob("*"):
        assert not path.is_file() or PASSWORD.encode() not in path.read_bytes(), path
    engagement = load_engagement(workspace)
    assert [event["action"] for event in engagement.audit_log] == ["add-node", "provision-node", "check-node"]
    assert "Allow tool execution" in result["next_step"]
    controls = engagement.agent_controls
    assert not controls.allow_tool_execution and not controls.allow_network_actions
    assert engagement.rules_of_engagement.allowed_assets == []


@pytest.mark.parametrize("case, message", [
    ("wrong password", "did not accept that password"), ("wrong sudo password", "sudo did not accept"),
    ("not a sudoer", "usermod -aG sudo tester"), ("other system", "this one is Debian GNU/Linux 13 amd64"),
    ("small disk", "has 3 GB free"), ("down", "Connection refused"), ("another host key", "no longer has the host key"),
])
def test_a_refusal_before_the_install_leaves_nothing_behind(lab, case, message):
    workspace, machine = lab
    password = PASSWORD
    if case == "wrong password":
        password = "wrong"
    elif case == "wrong sudo password":
        (machine.folder / "sudo_password").write_text("another")
    elif case == "not a sudoer":
        (machine.folder / "not_sudoer").touch()
    elif case == "other system":
        (machine.folder / "os-release").write_text('ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13"\n')
    elif case == "small disk":
        machine.program("df", "#!/bin/sh\necho header\necho /dev/vda1 0 0 4000000 0 /\n")
    elif case == "down":
        machine.set(down=True)
    else:
        machine.set(host_key=HOST_KEY[:-4] + "AAAA")
    with pytest.raises(node_setup.SetupError, match=re.escape(message)):
        set_up(workspace, password)
    assert machine.keys() == ""
    assert files(workspace / "execution-nodes") == []
    assert load_engagement(workspace).execution_nodes == []


def test_a_failed_registration_takes_the_key_back(lab, monkeypatch):
    workspace, machine = lab
    (machine.folder / ".ssh").mkdir()
    (machine.folder / ".ssh" / "authorized_keys").write_text("ssh-ed25519 AAAA someone-else\n")

    def frozen(*args):
        raise PermissionError("Agent actions are frozen.")
    monkeypatch.setattr(node_setup, "save_node", frozen)
    with pytest.raises(PermissionError):
        set_up(workspace)
    assert machine.keys() == "ssh-ed25519 AAAA someone-else\n"
    assert files(workspace / "execution-nodes") == []


def test_a_machine_without_password_logins_gets_one_key_to_install_by_hand(lab):
    workspace, machine = lab
    machine.set(methods="publickey")
    messages = []
    for _ in range(2):
        with pytest.raises(node_setup.KeyNeeded) as refused:
            set_up(workspace)
        messages.append(str(refused.value))
    assert messages[0] == messages[1], "a second try must ask for the same key"
    (machine.folder / ".ssh").mkdir()
    (machine.folder / ".ssh" / "authorized_keys").write_text(messages[0].rsplit(": ", 1)[1] + "\n")
    assert set_up(workspace)[0]["result"]["ok"]


def test_an_install_that_stops_keeps_the_node_and_an_update_finishes_it(lab):
    workspace, machine = lab
    machine.provision("echo 'E: Could not get lock' >&2; exit 100")
    with pytest.raises(node_setup.SetupError, match="E: Could not get lock"):
        set_up(workspace)
    (node,) = load_engagement(workspace).execution_nodes
    assert node.status is NodeStatus.PLANNED
    key = Path(node.identity_file).read_bytes()
    with pytest.raises(ValueError, match="already node-01"):
        set_up(workspace)
    machine.provision("true")
    engagement = load_engagement(workspace)
    engagement.agent_controls.allow_tool_execution = engagement.agent_controls.allow_network_actions = True
    save_engagement(workspace, engagement)
    updated = node_setup.set_up(workspace, {"id": node.id}, PASSWORD, lambda *_: None)
    assert updated["result"]["ok"] and updated["next_step"] == ""
    assert Path(node.identity_file).read_bytes() == key and len(machine.keys().splitlines()) == 1


def test_tools_that_did_not_install_are_named_and_the_node_is_not_ready(lab):
    workspace, machine = lab
    machine.provision("echo 'FAILED nuclei: download failed' >&2; exit 1")
    probe = {**machine.settings["probe"], "ver fakescan": ""}
    machine.set(probe=probe)
    result, _ = set_up(workspace)
    assert result["failed"] == ["nuclei: download failed"] and result["node"]["status"] == "mismatch"


def test_the_machine_says_how_the_install_ended_whatever_its_ssh_client_says(lab):
    workspace, machine = lab
    machine.set(bad_close=True)
    assert set_up(workspace)[0]["result"]["ok"], "OpenSSH for Windows can fail after the session has finished"
    machine.set(bad_close=False, cut=True)
    with pytest.raises(node_setup.SetupError, match="connection to the machine broke"):
        node_setup.set_up(workspace, {"id": "EXN-0001"}, PASSWORD, lambda *_: None)


def test_a_second_setup_on_the_machine_is_refused(lab):
    workspace, machine = lab
    machine.program("flock", "#!/bin/sh\nexit 75\n")
    with pytest.raises(node_setup.SetupError, match="still running on that machine"):
        set_up(workspace)


def test_an_update_takes_the_node_out_of_use_and_waits_for_its_runs(lab, monkeypatch):
    workspace, _ = lab
    node_id = set_up(workspace)[0]["node"]["id"]
    monkeypatch.setattr(node_admin.LiveTools, "list", lambda self: [{"node_id": node_id, "status": "running"}])
    for change in (node_admin.begin_update, node_admin.remove_node):
        with pytest.raises(ValueError, match="A run is using node-01"):
            change(workspace, node_id)
    monkeypatch.setattr(node_admin.LiveTools, "list", lambda self: [])
    node_admin.begin_update(workspace, node_id)
    (node,) = load_engagement(workspace).execution_nodes
    assert node.status is NodeStatus.PLANNED and node.binaries == {} and node.images == []


def test_setup_needs_the_admin_and_an_active_engagement(lab):
    workspace, machine = lab
    engagement = load_engagement(workspace)
    engagement.agent_controls.frozen = True
    save_engagement(workspace, engagement)
    for change in (lambda: set_up(workspace), lambda: node_setup.read_host_key(workspace, ADDRESS, 22, "tester")):
        with pytest.raises(PermissionError, match="frozen"):
            change()
    engagement = load_engagement(workspace)
    engagement.agent_controls.frozen, engagement.admin_authority.admin_name = False, "someone"
    save_engagement(workspace, engagement)
    with pytest.raises(PermissionError, match="Admin authority"):
        set_up(workspace)
    assert not (machine.folder / "calls.jsonl").exists()


def test_the_fingerprint_is_the_one_ssh_keygen_prints(lab, tmp_path):
    workspace, _ = lab
    shown = node_setup.read_host_key(workspace, ADDRESS, 22, "tester")
    assert shown.key == HOST_KEY
    public = tmp_path / "host.pub"
    public.write_text(HOST_KEY + "\n")
    printed = subprocess.run(["ssh-keygen", "-lf", str(public)], capture_output=True, text=True, check=True).stdout
    assert shown.fingerprint == printed.split()[1]


def test_removing_a_node_deletes_only_the_key_the_console_made_and_says_what_stays(lab, tmp_path, capsys):
    workspace, machine = lab
    set_up(workspace)
    assert main(["remove-node", str(workspace), "EXN-0001"]) == 0
    said = capsys.readouterr().out
    assert files(workspace / "execution-nodes") == [] and load_engagement(workspace).execution_nodes == []
    assert "sudo rm -rf /opt/redteam" in said and "ghcr.io/zaproxy/zaproxy:2.17.0" in said
    assert "every container and volume" in said, "purging docker.io deletes what Docker holds for anyone"
    clear = next(line.strip() for line in said.splitlines() if "authorized_keys" in line and "sed" in line)
    subprocess.run(["sh", "-c", clear], env={**os.environ, "HOME": str(machine.folder)}, check=True)
    assert machine.keys() == ""
    # A node added by hand keeps the person's own key file, and IDs are never given out twice.
    node = ssh_node(tmp_path / "elsewhere", id="EXN-0002")
    engagement = load_engagement(workspace)
    engagement.execution_nodes.append(node)
    save_engagement(workspace, engagement)
    node_admin.remove_node(workspace, "EXN-0002")
    assert Path(node.identity_file).is_file()
    assert set_up(workspace)[0]["node"]["id"] == "EXN-0002", "EXN-0001 belongs to the removed node's runs"


def test_the_packages_a_removal_names_are_the_ones_the_provisioner_installs():
    pins = {path.stem for path in (execution_nodes.NODE_FILES / "tools").glob("*.toml") if 'install = "apt"' in path.read_text()}
    provision = (execution_nodes.NODE_FILES / "provision.sh").read_text()
    # findutils and the rest of provision.sh's packages belong to Ubuntu itself.
    assert pins == {"nmap", "openjdk-25-jdk-headless", "findutils"} and "docker.io" in provision


def test_the_command_line_setup_needs_a_matching_fingerprint_and_reads_the_password_from_a_file(lab, tmp_path, capsys, monkeypatch):
    workspace, machine = lab
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    secret = tmp_path / "password"
    secret.write_text(PASSWORD + "\n")
    base = ["setup", str(workspace), "--address", ADDRESS, "--user", "tester", "--password-file", str(secret)]
    assert main(base) == 1 and main([*base, "--fingerprint", "SHA256:other"]) == 1
    assert machine.keys() == ""
    fingerprint = node_setup.fingerprint(HOST_KEY)
    assert main([*base, "--fingerprint", fingerprint]) == 0
    assert "node-01 (EXN-0001) is ready" in capsys.readouterr().out
    assert main(base) == 0, "a second setup of the same machine updates it"
    assert "already node-01" in capsys.readouterr().out
    assert main(["update-node", str(workspace), "EXN-0001", "--password-file", str(secret)]) == 0


def test_a_background_setup_reports_its_end_and_never_the_password(lab):
    workspace, _ = lab
    node_setup.start_setup(workspace, payload(), PASSWORD)
    for thread in [item for item in node_setup.threading.enumerate() if item.name == "node-setup"]:
        thread.join(timeout=60)
    status = node_setup.setup_status(workspace)
    assert status["state"] == "done" and status["ready"] and status["node_id"] == "EXN-0001"
    assert PASSWORD not in json.dumps(status)


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
@pytest.mark.parametrize("failure, said", [(node_setup.SetupError("Say this."), "Say this."),
                                           (RuntimeError("a bug"), "an error of its own")])
def test_every_ending_of_a_background_setup_lets_the_next_one_start(lab, monkeypatch, failure, said):
    workspace, _ = lab

    def fails(*args):
        raise failure
    monkeypatch.setattr(node_setup, "set_up", fails)
    for _ in range(2):
        node_setup.start_setup(workspace, payload(), PASSWORD)
        for thread in [item for item in node_setup.threading.enumerate() if item.name == "node-setup"]:
            thread.join(timeout=60)
        status = node_setup.setup_status(workspace)
        assert status["state"] == "failed" and said in status["error"]


def test_the_console_sets_a_node_up_updates_it_and_removes_it(lab):
    workspace, _ = lab
    with console(workspace) as server:
        def post(path: str, body: dict, token: str = "") -> tuple[int, dict]:
            status, _headers, text = call(server, "POST", path, body, {"X-RedTeam-Token": token or server.session_token})
            assert PASSWORD not in text and json.dumps(PASSWORD)[1:-1] not in text
            return status, json.loads(text)

        def ended() -> dict:
            for thread in [item for item in node_setup.threading.enumerate() if item.name == "node-setup"]:
                thread.join(timeout=60)
            text = call(server, "GET", "/api/node-setup", headers={"X-RedTeam-Token": server.session_token})[2]
            return json.loads(text)["job"]

        where = {"address": ADDRESS, "port": 22, "username": "tester"}
        assert post("/api/node-setup", payload(password=PASSWORD), token="wrong")[0] == 401
        for wrong in ({"address": ""}, {"address": "node.example.test"}, {"port": "ssh"}, {"username": "root"}):
            assert post("/api/node-setup", payload(password=PASSWORD, **wrong))[0] == 400, wrong
        assert node_setup.setup_status(workspace) is None
        status, shown = post("/api/node-host-key", where)
        assert status == 200 and shown["key"] == HOST_KEY and shown["name"] == "node-01"
        assert post("/api/node-setup", payload(password=PASSWORD))[0] == 200
        assert ended()["state"] == "done"
        assert post("/api/node-setup", {"id": "EXN-0001", "password": PASSWORD})[0] == 200
        assert (ended()["kind"], ended()["ready"]) == ("update", True)
        status, removed = post("/api/node-remove", {"id": "EXN-0001"})
        assert status == 200 and removed["left"][0]["clear"] == "sudo rm -rf /opt/redteam"


def test_the_console_takes_no_password_from_another_host(lab, monkeypatch):
    workspace, machine = lab
    with console(workspace) as server:
        handler = server.RequestHandlerClass
        setup = handler.setup

        def from_elsewhere(self) -> None:
            self.client_address = ("192.0.2.77", 50000)
            setup(self)
        monkeypatch.setattr(handler, "setup", from_elsewhere)
        status, _headers, text = call(server, "POST", "/api/node-setup", payload(password=PASSWORD),
                                      {"X-RedTeam-Token": server.session_token})
    assert status == 400 and "not taken over the network" in text and PASSWORD not in text
    assert node_setup.setup_status(workspace) is None and not (machine.folder / "calls.jsonl").exists()
