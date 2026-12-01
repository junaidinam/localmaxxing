from __future__ import annotations

from pathlib import Path
import stat
import sys
import time

import psutil
import pytest

from localmaxxing_runtime_core.workflow_runtime import (
    WorkflowRuntimeError,
    WorkflowRuntimeService,
)


ROOT = Path(__file__).resolve().parents[4]
VALID = ROOT / "protocols/lmxflow/conformance/v1/valid/basic-folder-flow.lmxflow"


def fixture(tmp_path: Path, *, persistent: bool = False) -> tuple[Path, Path, Path, Path]:
    flow = tmp_path / "Fixture.lmxflow"
    flow.write_bytes(VALID.read_bytes())
    workspace = tmp_path / "workspace"
    (workspace / "inputs").mkdir(parents=True)
    (workspace / "inputs/a.txt").write_text("alpha", encoding="utf-8")
    state = tmp_path / "state"
    engine = fake_engine(tmp_path, persistent=persistent)
    return flow, workspace, state, engine


def fake_engine(tmp_path: Path, *, persistent: bool) -> Path:
    path = tmp_path / ("persistent-engine" if persistent else "finite-engine")
    lines = [
        f"#!{sys.executable}",
        "import argparse, json, pathlib, subprocess, sys, time",
        "p=argparse.ArgumentParser(); s=p.add_subparsers(dest='command', required=True)",
        "r=s.add_parser('run-loop'); r.add_argument('document'); r.add_argument('--state-directory', required=True); r.add_argument('--run-id', required=True); r.add_argument('--inputs-path', required=True)",
        "c=s.add_parser('control'); c.add_argument('action'); c.add_argument('document'); c.add_argument('--state-directory', required=True); c.add_argument('--run-id', required=True); c.add_argument('--request-id', required=True)",
        "a=p.parse_args(); state=pathlib.Path(a.state_directory)",
        "status=(a.action + 'd') if a.command == 'control' else 'running'",
        "status='running' if status == 'resumed' else status",
        "payload={'schema_version':1,'run_id':a.run_id,'action':a.command,'workflow_state':status,'generation':1,'controller_epoch':1,'liveness':{'kind':'terminal' if status == 'stopped' else 'eligible_action','reason':status,'node_id':'','effect_id':'','wake_at_ms':None,'user_decision':''},'last_sequence':1,'wait_reason':'','wake_at_ms':None,'nodes':[],'outputs':[],'updated_at_ms':int(time.time()*1000)}",
        "(state/'engine-snapshot.json').write_text(json.dumps(payload), encoding='utf-8')",
    ]
    if persistent:
        lines.extend(
            [
                "if a.command == 'run-loop':",
                "    child=subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
                "    (state/'fake-child.pid').write_text(str(child.pid), encoding='utf-8')",
                "    time.sleep(60)",
            ]
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def wait_for(path: Path, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {path}")


def test_ungranted_run_fails_before_engine_launch(tmp_path: Path) -> None:
    flow, _, state, engine = fixture(tmp_path)
    service = WorkflowRuntimeService(state, engine_executable=engine)
    with pytest.raises(Exception, match="workflow_grant_required"):
        service.run(flow, inputs={"source": "inputs/a.txt"}, request_id="run-1")
    assert not list(state.rglob("runtime-state.json"))


def test_run_projects_durable_state_and_reopen_recovers_same_run(tmp_path: Path) -> None:
    flow, workspace, state, engine = fixture(tmp_path)
    service = WorkflowRuntimeService(state, engine_executable=engine)
    service.grant(flow, workspace)
    started = service.run(
        flow, inputs={"source": "inputs/a.txt"}, request_id="run-1"
    )
    run_id = started["runtime_state"]["run_id"]
    state_directory = Path(started["activation"]["state_directory"])
    wait_for(state_directory / "engine-snapshot.json")

    reopened = WorkflowRuntimeService(state, engine_executable=engine).snapshot(flow)
    assert reopened["runtime_state"]["run_id"] == run_id
    assert reopened["activation"]["workflow_sha256"] == started["activation"]["workflow_sha256"]
    assert flow.read_bytes() == VALID.read_bytes()


def test_stop_terminates_engine_tree_and_persists_exact_terminal_run(tmp_path: Path) -> None:
    flow, workspace, state, engine = fixture(tmp_path, persistent=True)
    service = WorkflowRuntimeService(state, engine_executable=engine)
    service.grant(flow, workspace)
    started = service.run(
        flow, inputs={"source": "inputs/a.txt"}, request_id="run-1"
    )
    state_directory = Path(started["activation"]["state_directory"])
    child_path = state_directory / "fake-child.pid"
    wait_for(child_path)
    child_pid = int(child_path.read_text(encoding="utf-8"))
    assert psutil.pid_exists(child_pid)

    stopped = service.stop(flow, request_id="stop-1")

    assert stopped["runtime_state"]["run_id"] == started["runtime_state"]["run_id"]
    assert stopped["runtime_state"]["status"] == "stopped"
    assert stopped["runtime_state"]["process_active"] is False
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and psutil.pid_exists(child_pid):
        time.sleep(0.02)
    assert not psutil.pid_exists(child_pid)


def test_revoke_stops_run_and_removes_future_authority(tmp_path: Path) -> None:
    flow, workspace, state, engine = fixture(tmp_path, persistent=True)
    service = WorkflowRuntimeService(state, engine_executable=engine)
    service.grant(flow, workspace)
    service.run(flow, inputs={"source": "inputs/a.txt"}, request_id="run-1")

    revoked = service.revoke(flow, request_id="revoke-1")

    assert revoked["grant_status"] == "revoked"
    with pytest.raises(Exception, match="workflow_grant_revoked"):
        service.run(flow, inputs={"source": "inputs/a.txt"}, request_id="run-2")


def test_engine_path_must_be_exact_executable_not_symlink(tmp_path: Path) -> None:
    _, _, state, engine = fixture(tmp_path)
    link = tmp_path / "engine-link"
    link.symlink_to(engine)
    with pytest.raises(WorkflowRuntimeError, match="workflow_engine_unavailable"):
        WorkflowRuntimeService(state, engine_executable=link)
