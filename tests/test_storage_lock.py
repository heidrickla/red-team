"""The workspace transaction: one writer at a time across threads and processes, and no stale save ever lands."""
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import redteam_ai_toolkit
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import (
    StaleEngagement,
    engagement_transaction,
    load_engagement,
    save_engagement,
    workspace_lock,
)

PACKAGE_ROOT = str(Path(redteam_ai_toolkit.__file__).resolve().parents[1])

HOLDER = """
import sys
from pathlib import Path
from redteam_ai_toolkit.storage import workspace_lock
with workspace_lock(Path(sys.argv[1])):
    print("held", flush=True)
    sys.stdin.readline()
print("released", flush=True)
"""

WRITER = """
import sys
from pathlib import Path
from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.storage import engagement_transaction
for index in range(int(sys.argv[2])):
    with engagement_transaction(Path(sys.argv[1])) as engagement:
        engagement.audit_log.append(AuditEvent.create("tick", sys.argv[3], index=index).to_json())
"""


def child(script: str, *args: str, stdin=None) -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": PACKAGE_ROOT}
    return subprocess.Popen([sys.executable, "-c", script, *args], stdin=stdin, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=env)


def finish(process: subprocess.Popen) -> tuple[int, str]:
    try:
        _, error = process.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        process.kill()
        _, error = process.communicate()
    return process.returncode, error


@pytest.fixture
def workspace(tmp_path):
    save_engagement(tmp_path, Engagement("Lock test", "Avery"))
    return tmp_path


def test_another_process_holding_the_lock_excludes_this_one(workspace):
    holder = child(HOLDER, str(workspace), stdin=subprocess.PIPE)
    try:
        assert holder.stdout.readline().strip() == "held", holder.stderr.read()
        lock = workspace_lock(workspace)
        assert lock.acquire(blocking=False) is False, "took the lock another process holds"

        acquired = threading.Event()

        def take() -> None:
            with lock:
                acquired.set()

        waiter = threading.Thread(target=take, daemon=True)
        waiter.start()
        assert not acquired.wait(0.5), "a blocking acquire went past another process's lock"
        holder.stdin.write("\n")
        holder.stdin.flush()
        assert acquired.wait(10), "the lock was not granted once the other process released it"
        waiter.join(5)
    finally:
        # communicate closes stdin itself, which releases a holder still waiting; a stdin closed here first makes
        # its POSIX flush raise.
        assert finish(holder)[0] == 0


def test_the_lock_is_reentrant_in_a_thread_and_exclusive_across_threads(workspace):
    lock = workspace_lock(workspace)
    seen: list[bool] = []
    with lock, lock:
        other = threading.Thread(target=lambda: seen.append(lock.acquire(blocking=False)))
        other.start()
        other.join(5)
    assert seen == [False]
    assert lock.acquire(blocking=False) is True
    lock.release()


def test_concurrent_writers_in_processes_and_threads_lose_no_update(workspace):
    rounds = 15
    writers = [child(WRITER, str(workspace), str(rounds), f"process-{index}") for index in range(3)]

    def local() -> None:
        from redteam_ai_toolkit.audit import AuditEvent
        for index in range(rounds):
            with engagement_transaction(workspace) as engagement:
                engagement.audit_log.append(AuditEvent.create("tick", "thread", index=index).to_json())

    thread = threading.Thread(target=local)
    thread.start()
    thread.join(120)
    results = [finish(process) for process in writers]

    assert [code for code, _ in results] == [0, 0, 0], [error for _, error in results]
    rows = load_engagement(workspace).audit_log
    by_actor: dict[str, list[int]] = {}
    for row in rows:
        by_actor.setdefault(row["actor"], []).append(row["details"]["index"])
    assert by_actor == {name: list(range(rounds)) for name in ("process-0", "process-1", "process-2", "thread")}


def test_a_copy_loaded_before_another_save_is_never_saved(workspace):
    stale = load_engagement(workspace)
    current = load_engagement(workspace)
    current.rules_of_engagement.notes = "newer"
    save_engagement(workspace, current)

    stale.rules_of_engagement.notes = "older"
    with pytest.raises(StaleEngagement):
        save_engagement(workspace, stale)
    assert load_engagement(workspace).rules_of_engagement.notes == "newer"


def test_a_copy_loaded_outside_a_transaction_cannot_overwrite_another_process(workspace):
    outside = load_engagement(workspace)
    assert finish(child(WRITER, str(workspace), "1", "process"))[0] == 0

    outside.rules_of_engagement.notes = "stale"
    with pytest.raises(StaleEngagement):
        save_engagement(workspace, outside)
    stored = load_engagement(workspace)
    assert stored.rules_of_engagement.notes == "" and [row["actor"] for row in stored.audit_log] == ["process"]


def test_a_new_engagement_never_replaces_a_stored_one(workspace):
    with pytest.raises(StaleEngagement, match="already exists"):
        save_engagement(workspace, Engagement("Replacement", "Mallory"))
    assert load_engagement(workspace).name == "Lock test"


def test_a_copy_stays_current_after_its_own_save(workspace):
    engagement = load_engagement(workspace)
    engagement.rules_of_engagement.notes = "first"
    save_engagement(workspace, engagement)
    engagement.rules_of_engagement.notes = "second"
    save_engagement(workspace, engagement)
    assert load_engagement(workspace).rules_of_engagement.notes == "second"


def test_a_transaction_that_raises_saves_nothing(workspace):
    with pytest.raises(ValueError):
        with engagement_transaction(workspace) as engagement:
            engagement.rules_of_engagement.notes = "half done"
            raise ValueError("refused")
    assert load_engagement(workspace).rules_of_engagement.notes == ""
