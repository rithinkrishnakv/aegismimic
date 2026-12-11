import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from core.process import ProcessInfo  # noqa: E402


def make_proc(
    exe="/bin/bash", user="youruser", parent="/bin/bash", cmdline=None, pid=4242
):
    return ProcessInfo(
        pid=pid,
        exe=exe,
        ppid=100,
        parent_exe=parent,
        cmdline=cmdline or [exe],
        username=user,
        open_fd_count=3,
        open_paths=[],
        start_time=0.0,
    )


@pytest.fixture
def proc():
    return make_proc
