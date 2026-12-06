"""One analysis through a real Ghidra. Skipped unless REDTEAM_REAL_GHIDRA=1 and Ghidra and a JDK are installed.

The other Ghidra tests use a fake `analyzeHeadless`, so they cannot catch an export script that does not compile
against the installed Ghidra (the first real run failed on a `DefinedDataIterator.definedStrings` call that
Ghidra 12.2 does not have). Run this on a node after changing `ExportAnalysis.java` or the pinned Ghidra version.
"""
import os
import shutil
import time

import pytest

from redteam_ai_toolkit import ghidra
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import save_engagement

pytestmark = pytest.mark.skipif(os.environ.get("REDTEAM_REAL_GHIDRA") != "1", reason="set REDTEAM_REAL_GHIDRA=1 on a host with Ghidra")


def test_a_real_binary_exports_functions_and_strings(tmp_path):
    save_engagement(tmp_path, Engagement("Real Ghidra", "Avery", admin_authority=AdminAuthority(admin_name="Avery")))
    (tmp_path / "bin").mkdir()
    shutil.copy("/bin/true", tmp_path / "bin" / "target.elf")
    job = ghidra.analyze(tmp_path, "bin/target.elf")["job_id"]
    deadline = time.time() + 900
    state = ghidra.job(tmp_path, job)
    while state["status"] == "running" and time.time() < deadline:
        time.sleep(5)
        state = ghidra.job(tmp_path, job)
    assert state["status"] == "done", state
    assert ghidra.functions(tmp_path, job, limit=5)
    assert ghidra.strings(tmp_path, job, min_length=4, limit=5)
