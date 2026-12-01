from __future__ import annotations

"""Independent Runtime CLI; no Studio or Atlas controller."""

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

from . import __version__
from .reader_capabilities import reader_capabilities
from .generated_app_activation import (
    GeneratedAppActivationError,
    prepare_generated_app_activation,
)
from .generated_app_backend import (
    GeneratedAppBackendError,
    GeneratedBackendProcessIdentity,
    start_generated_app_backend,
    stop_generated_app_backend,
    supervise_generated_app_backend,
    run_generated_app_backend_child,
)
from .generated_app_data import GeneratedAppDataError
from .python_handler_protocol import PythonHandlerProtocolError
from .python_wasi_application import (
    NativePythonApplicationAdmission,
    PythonWasiApplicationError,
    PythonWasiApplicationResources,
    PythonWasiApplicationSession,
)
from .outcome_activation import OutcomeActivationError, prepare_outcome_activation
from localmaxxing_lmxapp.lmxapp_conformance import inspect_lmxapp, validate_lmxapp


RUNTIME_NAME = "LocalMaxxing Runtime"
RUNTIME_CLI_SCHEMA_VERSION = 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="localmaxxing-runtime",
        description="Validate and prepare LMXApp documents without Studio.",
    )
    parser.add_argument("--version", action="version", version=f"{RUNTIME_NAME} {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    reader = commands.add_parser('reader-capabilities', help='Describe package reader compatibility independently of display version.')
    reader.add_argument('--json', action='store_true')
    identity = commands.add_parser("runtime-dependency-identity", help="Describe the loaded Python/SQLite dependencies without a project.")
    identity.add_argument("--json", action="store_true")
    reservation = commands.add_parser('native-storage-reservation', help=argparse.SUPPRESS)
    reservation.add_argument('--root', required=True, type=Path)
    reservation.add_argument('--bytes', required=True, type=int)
    for command in ("inspect", "validate"):
        child = commands.add_parser(command)
        child.add_argument("package", type=Path)
        child.add_argument("--json", action="store_true", dest="as_json")
    prepare = commands.add_parser("prepare-open")
    prepare.add_argument("package", type=Path)
    prepare.add_argument("--cache-root", required=True, type=Path)
    prepare.add_argument("--expected-sha256")
    prepare.add_argument("--json", action="store_true", dest="as_json")

    use = commands.add_parser("prove-use", help="Run an exact native open/use/close/reopen acceptance plan.")
    use.add_argument("package", type=Path)
    use.add_argument("--expected-sha256", required=True)
    use.add_argument("--use-plan", type=Path, required=True)
    use.add_argument("--use-plan-sha256", required=True)
    use.add_argument("--acceptance-sha256", required=True)
    use.add_argument("--runtime-build-sha256", required=True)
    use.add_argument("--host-app", type=Path, required=True)
    use.add_argument("--proof-root", type=Path, required=True)
    use.add_argument("--fixtures", type=Path, help="JSON mapping first/reopen fixture IDs to local paths.")
    use.add_argument("--timeout", type=int, default=60)
    use.add_argument("--json", action="store_true", dest="as_json")

    backend_start = commands.add_parser(
        "app-backend-start",
        help="Start a supervised backend for a validated LMXApp document.",
    )
    backend_start.add_argument("package", type=Path)
    backend_start.add_argument("--parent-pid", required=True, type=int)
    backend_start.add_argument("--project-root", type=Path)
    backend_start.add_argument("--runtime-root", type=Path)
    backend_start.add_argument("--cache-root", type=Path)
    backend_start.add_argument("--data-root", type=Path)
    backend_start.add_argument("--json", action="store_true", dest="as_json")

    backend_stop = commands.add_parser(
        "app-backend-stop",
        help="Stop an identity-bound Runtime backend session.",
    )
    backend_stop.add_argument("state_path", type=Path)
    backend_stop.add_argument("--runtime-root", type=Path)
    backend_stop.add_argument("--json", action="store_true", dest="as_json")

    backend_supervise = commands.add_parser(
        "app-backend-supervise",
        help=argparse.SUPPRESS,
    )
    backend_supervise.add_argument("package", type=Path)
    backend_supervise.add_argument("--expected-sha256", required=True)
    backend_supervise.add_argument("--state-path", required=True, type=Path)
    backend_supervise.add_argument("--parent-pid", required=True, type=int)
    backend_supervise.add_argument("--parent-birth-time", required=True, type=float)
    backend_supervise.add_argument("--port", required=True, type=int)
    backend_supervise.add_argument("--backend-port", required=True, type=int)
    backend_supervise.add_argument("--runtime-root", type=Path)
    backend_supervise.add_argument("--cache-root", type=Path)
    backend_supervise.add_argument("--data-root", type=Path)

    backend_child = commands.add_parser(
        "app-backend-child",
        help=argparse.SUPPRESS,
    )
    backend_child.add_argument("package", type=Path)
    backend_child.add_argument("--expected-sha256", required=True)
    backend_child.add_argument("--cache-root", type=Path)
    python_session = commands.add_parser(
        "app-python-session",
        help=argparse.SUPPRESS,
    )
    python_session.add_argument("package", type=Path)
    python_session.add_argument("--cache-root", required=True, type=Path)
    python_session.add_argument("--data-root", required=True, type=Path)
    python_session.add_argument("--storage-root", type=Path)
    python_session.add_argument("--runtime-bundle", required=True, type=Path)
    static_session = commands.add_parser("app-static-records-session", help=argparse.SUPPRESS)
    static_session.add_argument("package", type=Path)
    static_session.add_argument("--cache-root", required=True, type=Path)
    static_session.add_argument("--data-root", required=True, type=Path)
    return parser


def _prove_use(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    from .generated_app_open import GeneratedAppOpenError, prove_generated_app_reopen_use
    try:
        if not 1 <= args.timeout <= 90:
            raise ValueError("native_use_timeout_invalid")
        fixtures = None
        if args.fixtures is not None:
            if args.fixtures.is_symlink() or args.fixtures.stat().st_size > 65536:
                raise ValueError("native_use_fixture_mapping_invalid")
            value = json.loads(args.fixtures.read_text(encoding="utf-8"))
            if (not isinstance(value, dict) or set(value) != {"first", "reopen"}
                    or any(not isinstance(rows, dict) or len(rows) > 32 for rows in value.values())
                    or any(not isinstance(path, str) for rows in value.values() for path in rows.values())):
                raise ValueError("native_use_fixture_mapping_invalid")
            fixtures = {phase: {key: Path(path) for key, path in rows.items()} for phase, rows in value.items()}
        result = prove_generated_app_reopen_use(
            args.package, expected_sha256=args.expected_sha256,
            use_plan_path=args.use_plan, expected_use_plan_sha256=args.use_plan_sha256,
            proof_root=args.proof_root, expected_acceptance_sha256=args.acceptance_sha256,
            expected_runtime_build_sha256=args.runtime_build_sha256,
            host_app=args.host_app, use_fixture_paths_by_phase=fixtures,
            use_timeout_seconds=args.timeout, process_exit_timeout_seconds=args.timeout)
        return 0, {"schema_version": 1, "runtime": RUNTIME_NAME, "ok": True,
                   "lifecycle": result.to_dict(), "proofs": [
                       {"path": str(proof.path), "sha256": proof.sha256}
                       for proof in (result.first, result.reopen)]}
    except (GeneratedAppOpenError, OSError, ValueError) as exc:
        return 2, {"schema_version": 1, "runtime": RUNTIME_NAME, "ok": False,
                   "error": {"code": "LOCALMAXXING-RUNTIME-E-NATIVE-USE",
                             "reason": getattr(exc, "reason", "native_use_input_invalid"),
                             "field": getattr(exc, "field", "")}}


def _prepare(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    inspected = inspect_lmxapp(args.package)
    package = inspected.payload.get("package", {}) if inspected.valid else {}
    if isinstance(package, dict) and package.get("container_version") == 2:
        try:
            activation = prepare_outcome_activation(
                args.package,
                cache_root=args.cache_root,
                expected_artifact_sha256=args.expected_sha256,
            )
        except OutcomeActivationError as exc:
            return 2, {
                "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
                "runtime": RUNTIME_NAME,
                "ok": False,
                "error": {
                    "code": "LOCALMAXXING-RUNTIME-E-OUTCOME-PREPARE",
                    "reason": exc.reason,
                    "field": exc.field,
                },
            }
        return 0, {
            "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
            "runtime": RUNTIME_NAME,
            "ok": True,
            "activation": activation.to_dict(),
            "launch_request": {
                "artifact_sha256": activation.artifact_sha256,
                "cache_manifest_sha256": activation.cache_manifest_sha256,
                "resource_namespace": activation.artifact_sha256,
                "entry_resource_path": activation.entry_resource_path,
                "app_id": activation.package_id,
                "name": activation.name,
                "version": activation.version,
                "runtime_kind": "portable_outcome",
                "artifact_role": activation.artifact_role,
                "readiness": activation.readiness,
                "network_policy": "none",
                "filesystem_policy": "read-only-payload",
                "execution_policy": "passive",
                "presentation_profile": activation.presentation_profile,
            },
        }
    try:
        activation = prepare_generated_app_activation(
            args.package,
            cache_root=args.cache_root,
            expected_artifact_sha256=args.expected_sha256,
        )
        from .app_package_env import install_declared
        try:
            package_receipt = install_declared(
                activation.content_root_path,
                env_dir=Path(activation.cache_path).parent / "app-env" / activation.artifact_sha256,
            )
        except (OSError, ValueError) as exc:
            package_receipt = {"status": "failed", "reason": type(exc).__name__}
        if package_receipt.get("status") == "failed":
            return (
                2,
                {
                    "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
                    "runtime": RUNTIME_NAME,
                    "ok": False,
                    "error": {
                        "code": "LOCALMAXXING-RUNTIME-E-PREPARE",
                        "reason": "app_package_install_failed",
                        "field": str(package_receipt.get("reason") or ""),
                    },
                    "reader": reader_capabilities(),
                },
            )
    except GeneratedAppActivationError as exc:
        return (
            2,
            {
                "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
                "runtime": RUNTIME_NAME,
                "ok": False,
                "error": {
                    "code": "LOCALMAXXING-RUNTIME-E-PREPARE",
                    "reason": exc.reason,
                    "field": exc.field,
                },
                "reader": reader_capabilities(),
            },
        )
    python_profile = activation.runtime_kind in {
        "python_stdlib_web",
        "python_handler_web",
    }
    return (
        0,
        {
            "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
            "runtime": RUNTIME_NAME,
            "ok": True,
            "activation": activation.to_dict(),
            "launch_request": {
                "artifact_sha256": activation.artifact_sha256,
                "cache_manifest_sha256": activation.cache_manifest_sha256,
                "resource_namespace": activation.resource_namespace,
                "entry_resource_path": activation.entry_resource_path,
                "app_id": activation.app_id,
                "name": activation.name,
                "version": activation.version,
                "runtime_kind": activation.runtime_kind,
                "artifact_role": activation.artifact_role,
                "readiness": activation.readiness,
                "network_policy": activation.network_policy,
                "filesystem_policy": activation.filesystem_policy,
                "execution_policy": (
                    "native-signature-adoption-and-release-gate-required"
                    if activation.runtime_kind == "python_handler_web"
                    else "denied-without-executable-trust"
                    if python_profile
                    else "static-policy-eligible"
                ),
            },
        },
    )


def _backend_start(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    try:
        session = start_generated_app_backend(
            args.package,
            parent_pid=args.parent_pid,
            project_root=args.project_root,
            runtime_root=args.runtime_root,
            cache_root=args.cache_root,
            data_root=args.data_root,
        )
    except GeneratedAppBackendError as exc:
        return 2, _backend_error("start", exc)
    return (
        0,
        {
            "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
            "runtime": RUNTIME_NAME,
            "ok": True,
            "session": session.to_dict(),
        },
    )


def _backend_stop(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    try:
        state = stop_generated_app_backend(
            args.state_path,
            runtime_root=args.runtime_root,
        )
    except GeneratedAppBackendError as exc:
        return 2, _backend_error("stop", exc)
    return (
        0,
        {
            "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
            "runtime": RUNTIME_NAME,
            "ok": True,
            "state": state,
        },
    )


def _backend_error(operation: str, exc: GeneratedAppBackendError) -> dict[str, Any]:
    return {
        "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
        "runtime": RUNTIME_NAME,
        "ok": False,
        "error": {
            "code": "LOCALMAXXING-RUNTIME-E-BACKEND",
            "operation": operation,
            "reason": exc.reason,
            "field": exc.field,
        },
    }


def _run_internal_backend_command(args: argparse.Namespace) -> int:
    try:
        if args.command == "app-backend-supervise":
            return supervise_generated_app_backend(
                args.package,
                expected_sha256=args.expected_sha256,
                state_path=args.state_path,
                parent=GeneratedBackendProcessIdentity(
                    args.parent_pid,
                    args.parent_birth_time,
                ),
                port=args.port,
                backend_port=args.backend_port,
                runtime_root=args.runtime_root,
                cache_root=args.cache_root,
                data_root=args.data_root,
            )
        return run_generated_app_backend_child(
            args.package,
            expected_sha256=args.expected_sha256,
            cache_root=args.cache_root,
        )
    except GeneratedAppBackendError:
        return 1


def _python_application_session(args: argparse.Namespace) -> int:
    """Serve one native-parent-bound V2 bridge session over JSON lines."""

    session: PythonWasiApplicationSession | None = None
    try:
        admission_frame = _read_python_session_frame()
        if (
            set(admission_frame) != {"type", "admission"}
            or admission_frame.get("type") != "admit"
        ):
            raise PythonWasiApplicationError("native_python_admission_invalid")
        admission = NativePythonApplicationAdmission.from_mapping(
            admission_frame.get("admission")
        )
        session = PythonWasiApplicationSession(
            args.package,
            cache_root=args.cache_root,
            data_root=args.data_root,
            storage_root=getattr(args, 'storage_root', None),
            resources=PythonWasiApplicationResources.from_runtime_bundle(
                args.runtime_bundle
            ),
            admission=admission,
        )
        _write_python_session_frame(
            {
                "schema_version": 1,
                "type": "ready",
                "session_id": admission.session_id,
                "artifact_sha256": session.runtime.artifact_sha256,
                "effective_app_identity": (
                    session.initialization.effective_app_identity
                ),
                "helper_pid": session.helper_pid,
            }
        )
        while True:
            frame = _read_python_session_frame()
            if frame == {
                "schema_version": 1,
                "type": "shutdown",
                "session_id": admission.session_id,
            }:
                _write_python_session_frame(
                    {
                        "schema_version": 1,
                        "type": "closed",
                        "session_id": admission.session_id,
                    }
                )
                return 0
            if set(frame) == {
                "schema_version",
                "type",
                "session_id",
                "grant_id",
                "filename",
                "staged_path",
                "size_bytes",
                "sha256",
            } and (
                frame.get("schema_version") == 1
                and frame.get("type") == "install_file_grant"
                and frame.get("session_id") == admission.session_id
                and isinstance(frame.get("grant_id"), str)
                and isinstance(frame.get("filename"), str)
                and isinstance(frame.get("staged_path"), str)
                and type(frame.get("size_bytes")) is int
                and isinstance(frame.get("sha256"), str)
            ):
                session.install_file_grant_path(
                    grant_id=frame["grant_id"],
                    filename=frame["filename"],
                    staged_path=Path(frame["staged_path"]),
                    size_bytes=frame["size_bytes"],
                    sha256=frame["sha256"],
                )
                _write_python_session_frame(
                    {
                        "schema_version": 1,
                        "type": "file_grant_installed",
                        "session_id": admission.session_id,
                        "grant_id": frame["grant_id"],
                        "size_bytes": frame["size_bytes"],
                        "sha256": frame["sha256"],
                    }
                )
                continue
            if set(frame) == {
                "schema_version",
                "type",
                "session_id",
                "initial_data",
            } and (
                frame.get("schema_version") == 1
                and frame.get("type") == "install_use_initial_data"
                and frame.get("session_id") == admission.session_id
                and isinstance(frame.get("initial_data"), dict)
            ):
                session.install_use_initial_data(frame["initial_data"])
                _write_python_session_frame(
                    {
                        "schema_version": 1,
                        "type": "use_initial_data_installed",
                        "session_id": admission.session_id,
                    }
                )
                continue
            if frame == {
                "schema_version": 1,
                "type": "read_use_storage",
                "session_id": admission.session_id,
            }:
                _write_python_session_frame(
                    {
                        "schema_version": 1,
                        "type": "use_storage",
                        "session_id": admission.session_id,
                        "storage": session.read_use_storage(),
                    }
                )
                continue
            if (set(frame) == {'schema_version', 'type', 'session_id', 'specs'}
                    and frame['schema_version'] == 1 and frame['type'] == 'read_workflow_trace'
                    and frame['session_id'] == admission.session_id):
                _write_python_session_frame({'schema_version': 1, 'type': 'workflow_trace',
                    'session_id': admission.session_id, 'trace': session.read_workflow_trace(frame['specs'])})
                continue
            if set(frame) != {
                "schema_version",
                "type",
                "session_id",
                "request_id",
                "method",
                "params",
            } or (
                frame.get("schema_version") != 1
                or frame.get("type") != "invoke"
                or frame.get("session_id") != admission.session_id
                or not isinstance(frame.get("request_id"), str)
                or not isinstance(frame.get("method"), str)
                or not isinstance(frame.get("params"), dict)
            ):
                raise PythonWasiApplicationError(
                    "native_python_bridge_frame_invalid"
                )
            result = session.invoke(
                request_id=frame["request_id"],
                method=frame["method"],
                params=frame["params"],
            )
            _write_python_session_frame(
                {
                    "schema_version": 1,
                    "type": "result",
                    "session_id": admission.session_id,
                    "request_id": frame["request_id"],
                    "result": result,
                }
            )
    except EOFError:
        return 0
    except GeneratedAppDataError as exc:
        _write_python_session_frame(
            {
                "schema_version": 1,
                "type": "error",
                "code": f"python_data_{exc.reason}",
            }
        )
        return 2
    except (PythonWasiApplicationError, PythonHandlerProtocolError) as exc:
        _write_python_session_frame(
            {
                "schema_version": 1,
                "type": "error",
                "code": getattr(exc, "code", "native_python_session_failed"),
            }
        )
        return 2
    except Exception:
        _write_python_session_frame(
            {
                "schema_version": 1,
                "type": "error",
                "code": "native_python_session_failed",
            }
        )
        return 2
    finally:
        if session is not None:
            session.close()


def _read_python_session_frame() -> dict[str, Any]:
    line = sys.stdin.buffer.readline(65_537)
    if not line:
        raise EOFError
    if len(line) > 65_536 or not line.endswith(b"\n"):
        raise PythonWasiApplicationError("native_python_bridge_frame_invalid")
    try:
        value = json.loads(
            line,
            object_pairs_hook=_closed_python_session_object,
            parse_constant=_reject_python_session_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise PythonWasiApplicationError(
            "native_python_bridge_frame_invalid"
        ) from exc
    if not isinstance(value, dict):
        raise PythonWasiApplicationError("native_python_bridge_frame_invalid")
    return value


def _closed_python_session_object(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_python_session_constant(_value: str) -> None:
    raise ValueError("non-finite JSON value")


def _write_python_session_frame(value: Mapping[str, Any]) -> None:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8") + b"\n"
    if len(encoded) > 65_536:
        encoded = (
            b'{"code":"native_python_bridge_result_oversize",'
            b'"schema_version":1,"type":"error"}\n'
        )
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def main(argv: Sequence[str] | None = None) -> int:
    selected = list(sys.argv[1:] if argv is None else argv)
    if selected[:1] == ["runtime-dependency-identity"]:
        from localmaxxing_shared.runtime_dependency_identity import dependency_identity_main
        return dependency_identity_main(selected[1:])
    args = _parser().parse_args(argv)
    if args.command == 'reader-capabilities':
        from .reader_capabilities import reader_capabilities
        sys.stdout.write(json.dumps(reader_capabilities(), sort_keys=True) + '\n')
        return 0
    if args.command == 'native-storage-reservation':
        from localmaxxing_shared.storage_native import serve
        return serve(args.root, args.bytes, sys.stdin.buffer, sys.stdout.buffer)
    if args.command == "app-static-records-session":
        from .static_records_session import serve_static_records
        return serve_static_records(args)
    if args.command == "app-python-session":
        return _python_application_session(args)
    if args.command in {"app-backend-supervise", "app-backend-child"}:
        return _run_internal_backend_command(args)
    if args.command == "prepare-open":
        status, payload = _prepare(args)
    elif args.command == "prove-use":
        status, payload = _prove_use(args)
    elif args.command == "app-backend-start":
        status, payload = _backend_start(args)
    elif args.command == "app-backend-stop":
        status, payload = _backend_stop(args)
    else:
        operation = inspect_lmxapp if args.command == "inspect" else validate_lmxapp
        result = operation(args.package)
        status = result.exit_status
        payload = {
            "schema_version": RUNTIME_CLI_SCHEMA_VERSION,
            "runtime": RUNTIME_NAME,
            "ok": result.valid,
            "lmxapp": result.payload,
        }
    if args.as_json:
        sys.stdout.write(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        )
    elif status == 0:
        sys.stdout.write(f"{RUNTIME_NAME}: {args.command} ready\n")
    else:
        error = payload.get("error") or payload.get("lmxapp", {}).get("error", {})
        sys.stderr.write(f"{error.get('code', 'LOCALMAXXING-RUNTIME-E')}: {error.get('reason') or error.get('explanation', 'request failed')}\n")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
