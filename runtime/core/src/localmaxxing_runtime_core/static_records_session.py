"""Private, bounded native-to-core records pipe. Never executes app source."""
import sys
from pathlib import PurePosixPath
from .static_records import StaticRecordStore, StaticRecordsError, canonical, _decode, _fields

MAX_FRAME = 1_100_000


def serve_static_records(args, *, input_stream=None, output_stream=None):
    from .generated_app_activation import prepare_generated_app_activation
    from .generated_app_runtime import prepare_generated_app_runtime
    incoming = input_stream if input_stream is not None else sys.stdin.buffer
    outgoing = output_stream if output_stream is not None else sys.stdout.buffer
    store = None
    def read():
        raw = incoming.readline(MAX_FRAME + 1)
        if not raw:
            return None
        if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
            raise StaticRecordsError("records_frame_invalid")
        return _decode(raw)
    def write(value):
        raw = canonical(value) + b"\n"
        if len(raw) > MAX_FRAME:
            raise StaticRecordsError("records_frame_too_large")
        outgoing.write(raw)
        outgoing.flush()
    try:
        admission = read()
        _fields(admission, {"type", "artifact_sha256", "app_id", "publisher_identity_sha256", "signing_request_sha256"})
        if admission["type"] != "admit":
            raise StaticRecordsError("records_admission_required")
        activation = prepare_generated_app_activation(args.package, cache_root=args.cache_root)
        candidate = activation.static_records
        if candidate is None or admission != {"type": "admit", "artifact_sha256": activation.artifact_sha256,
            "app_id": activation.app_id, "publisher_identity_sha256": candidate.publisher_identity_sha256,
            "signing_request_sha256": candidate.signing_request_sha256}:
            raise StaticRecordsError("records_admission_changed")
        runtime = prepare_generated_app_runtime(args.package, cache_root=args.cache_root)
        if runtime.artifact_sha256 != activation.artifact_sha256:
            raise StaticRecordsError("records_artifact_changed")
        migrations = []
        for path in runtime.plan.data_migrations:
            location = runtime.content_root_path.joinpath(*PurePosixPath(path).parts)
            if location.is_symlink() or location.stat().st_size > 65_536:
                raise StaticRecordsError("records_migration_invalid")
            migrations.append(_decode(location.read_bytes()))
        store = StaticRecordStore(args.data_root, publisher=candidate.publisher_identity_sha256,
            app_id=activation.app_id, schema_version=candidate.data_schema_version,
            migrations=migrations, ephemeral=candidate.data_mode == "ephemeral")
        write({"type": "ready", "artifact_sha256": activation.artifact_sha256, "app_identity": store.identity})
        while True:
            request = read()
            if request is None:
                return 0
            try:
                result = store.invoke(request)
                write({"ok": True, "value": result})
            except (StaticRecordsError, OSError) as exc:
                write({"ok": False, "error": exc.reason if isinstance(exc, StaticRecordsError) else "records_storage_unavailable"})
    except (ValueError, OSError, KeyError, TypeError) as exc:
        write({"ok": False, "error": exc.reason if isinstance(exc, StaticRecordsError) else "records_session_unavailable"})
        return 1
    finally:
        if store is not None:
            store.close()
