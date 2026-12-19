"""A timed-out node probe at gateway start ends everything it started.

``cli._node_ok`` and the doctor's node row (``node -v``), ``cli._ensure_node`` and
``env.ensure_node`` (``bash ensure-node.sh``) keep their child in the caller's process
group, so a terminal's
Ctrl-C and hang-up still reach it. A timeout must still stop the child's
descendants, not only the child. Each stand-in here forks a long-lived child (a
wrapper that does not ``exec``), and the timeout is forced only once both pids of
that child are on disk, so the outcome never depends on how fast the runner is.
A cancelled gateway start (its first Ctrl-C) stops the probe's tree the same way.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from spawn_test_helpers import LONG_CHILD_WITH_GRANDCHILD, await_gone, await_pids, kill_leftovers

from kiro_crew import cli as kc_cli
from kiro_crew import cli_doctor, cli_server
from kiro_crew import env as env_mod
from kiro_crew import platform_compat

pytestmark = pytest.mark.skipif(
    not platform_compat.IS_POSIX, reason="POSIX shell stand-ins; Windows ends the tree by taskkill"
)


def _force_first_timed_wait(monkeypatch: pytest.MonkeyPatch, pidfile: Path) -> None:
    """Make this thread's first timed ``communicate`` time out, once *pidfile* names both pids."""
    real_communicate = subprocess.Popen.communicate
    pending = [True]
    # The patch is class-wide: a timed wait on another thread must not use it up.
    probe_thread = threading.get_ident()

    def communicate(self: Any, input: Any = None, timeout: float | None = None) -> Any:
        if timeout is not None and pending and threading.get_ident() == probe_thread:
            pending.clear()
            await_pids(pidfile)
            timeout = 0.01
        return real_communicate(self, input, timeout)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate)


def _write_forking_script(path: Path, pidfile: Path) -> None:
    # ``&`` then ``wait``: the shell cannot turn its last command into an exec, so the
    # long-lived child is the script's descendant, as behind a launcher that forks.
    child = shlex.join([sys.executable, "-c", LONG_CHILD_WITH_GRANDCHILD, str(pidfile)])
    path.write_text(f"#!/bin/sh\n{child} &\nwait\n", encoding="utf-8")
    path.chmod(0o755)


def _node_ok(tmp_path: Path, pidfile: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_forking_script(bin_dir / "node", pidfile)
    monkeypatch.setenv("PATH", str(bin_dir))
    assert kc_cli._node_ok() is False


def _doctor_node_row(tmp_path: Path, pidfile: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _write_forking_script(bin_dir / "node", pidfile)
    monkeypatch.setenv("PATH", str(bin_dir))
    cli_doctor._report_node([])


def _ensure_node(tmp_path: Path, pidfile: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_forking_script(tmp_path / "ensure-node.sh", pidfile)
    # The fallback probe after the timeout; this case is about the script's tree.
    monkeypatch.setattr(kc_cli, "_node_ok", lambda **_: False)
    assert kc_cli._ensure_node(str(tmp_path)) is False


def _env_ensure_node(tmp_path: Path, pidfile: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "ensure-node.sh"
    _write_forking_script(script, pidfile)
    monkeypatch.setattr(env_mod, "find_node_tool", lambda name, base=None: None)
    monkeypatch.setattr(env_mod, "_ensure_node_script", lambda: script)
    assert env_mod.ensure_node() is None


@pytest.mark.parametrize(
    "probe",
    [_node_ok, _doctor_node_row, _ensure_node, _env_ensure_node],
    ids=["node-ok", "doctor", "ensure-node", "env"],
)
def test_a_timed_out_node_probe_is_stopped_with_everything_it_started(
    probe: Callable[[Path, Path, pytest.MonkeyPatch], None],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pidfile = tmp_path / "pids"
    _force_first_timed_wait(monkeypatch, pidfile)
    pids: tuple[int, ...] = ()
    try:
        probe(tmp_path, pidfile, monkeypatch)
        pids = await_pids(pidfile)
        alive = [pid for pid in pids if not await_gone(pid)]
        assert alive == [], f"the probe's timeout left {alive} of {pids} running"
    finally:
        kill_leftovers(pids or (await_pids(pidfile) if pidfile.exists() else ()))


def test_a_node_that_answers_is_read_from_the_callers_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    group_file = tmp_path / "pgid"
    answer = (
        "import os, sys\n" "open(sys.argv[1], 'w').write(str(os.getpgrp()))\n" "print('v24.19.0')\n"
    )
    node = bin_dir / "node"
    node.write_text(
        f"#!/bin/sh\nexec {shlex.join([sys.executable, '-c', answer, str(group_file)])}\n",
        encoding="utf-8",
    )
    node.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    assert kc_cli._node_ok() is True
    # Not a session of its own: a terminal's Ctrl-C and hang-up still reach the probe.
    assert int(group_file.read_text(encoding="utf-8")) == os.getpgrp()


def _past_the_node_probe() -> bool:
    raise AssertionError("the cancelled gateway start went on past its node probe")


def test_a_cancelled_gateway_start_stops_the_node_install_it_waits_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancelled await does not reach the worker running ``ensure-node.sh``; ``stop`` does.

    Left waiting, the worker sits out the script's 120 s timeout, and the
    interpreter's exit waits for it, so a second Ctrl-C does not end the start.
    """
    pidfile = tmp_path / "pids"
    _write_forking_script(tmp_path / "ensure-node.sh", pidfile)
    monkeypatch.setenv("KIROCREW_PROJECT_DIR", str(tmp_path))
    monkeypatch.setattr(cli_server, "activate_mise", lambda: [])
    probes: list[object] = []
    monkeypatch.setattr(kc_cli, "_node_ok", lambda **kw: probes.append(kw) or False)
    monkeypatch.setattr(cli_server, "_should_reconcile_launchd_launcher", _past_the_node_probe)

    async def cancel_once_the_script_runs() -> tuple[bool, list[int]]:
        gateway = asyncio.create_task(cli_server._gateway(no_dashboard=True))
        pids: tuple[int, ...] = ()
        try:
            pids = await asyncio.to_thread(await_pids, pidfile)
            gateway.cancel()
            await asyncio.wait([gateway])
            alive = [pid for pid in pids if not await asyncio.to_thread(await_gone, pid)]
            return gateway.cancelled(), alive
        finally:
            # Before ``asyncio.run`` joins the worker, which waits on these pids.
            kill_leftovers(pids or (await_pids(pidfile) if pidfile.exists() else ()))

    cancelled, alive = asyncio.run(cancel_once_the_script_runs())
    assert cancelled
    assert alive == [], f"the cancelled start left {alive} of the install running"
    assert len(probes) == 1, "a stopped install must not probe node again"
