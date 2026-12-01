"""Project admission plus optional immutable-history retention quota.

A crash may conservatively overcharge; only exclusive offline reconciliation
may reduce the counter. No uncertain write receives a speculative refund.
"""
from contextlib import contextmanager
import os
from pathlib import Path

from .atomic_state import atomic_write_json_state, read_json_state
from .project_maintenance import _open, enter_project

POLICY = Path("atlas/policies/history-retention.json")
COUNTER = Path("runs/localmaxxing/history-quota.json")


class HistoryQuotaError(ValueError):
    def __init__(self, reason, *, reserved=0, limit=0, required=0):
        self.reason = reason
        self.capacity_snapshot = {"resource": "history_storage", "admission_class": "transient_pressure",
            "reason": reason, "reserved_bytes": reserved, "required_bytes": required,
            "free_bytes": max(0, limit - reserved), "wake_condition": "history_space_or_quota_available",
            "retention": "preserve_referenced_evidence", "scope": "selected_project"}
        super().__init__(reason)


def policy(root):
    try:
        value = read_json_state(POLICY, allowed_root=root)
    except FileNotFoundError:
        return None
    if (not isinstance(value, dict) or set(value) != {"version", "max_history_bytes", "minimum_age_seconds"}
            or type(value["version"]) is not int or value["version"] != 1
            or type(value["max_history_bytes"]) is not int or value["max_history_bytes"] < 1
            or type(value["minimum_age_seconds"]) is not int or value["minimum_age_seconds"] < 0):
        raise HistoryQuotaError("history_retention_policy_invalid")
    return value


def usage(root):
    value = read_json_state(COUNTER, allowed_root=root)
    if (not isinstance(value, dict) or set(value) != {"version", "reserved_bytes"}
            or type(value["version"]) is not int or value["version"] != 1
            or type(value["reserved_bytes"]) is not int or value["reserved_bytes"] < 0):
        raise HistoryQuotaError("history_quota_counter_invalid")
    return value["reserved_bytes"]


@contextmanager
def reserve_object(root, path, size):
    from .storage_budget import reserve
    with reserve(root, "history", 0 if Path(path).exists() else size):
        with _reserve_history_object(root, path, size):
            yield


@contextmanager
def _reserve_history_object(root, path, size):
    selected = policy(root)
    if selected is None:
        yield
        return
    if os.name != "posix":
        raise HistoryQuotaError("history_quota_platform_unsupported")
    import fcntl
    enter_project(root)
    # A distinct counter lock; the process activity lease remains shared.
    from .project_maintenance import LOCK_PATH
    fd = _open(Path(root), LOCK_PATH.with_name("history-quota.lock"))
    try:
        import stat
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise HistoryQuotaError("history_quota_lock_unsafe")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise HistoryQuotaError("history_quota_admission_in_flight") from exc
        if not Path(path).exists():
            current = usage(root)
            if current + size > selected["max_history_bytes"]:
                raise HistoryQuotaError("history_quota_exhausted", reserved=current,
                    limit=selected["max_history_bytes"], required=size)
            atomic_write_json_state(COUNTER, {"version": 1, "reserved_bytes": current + size}, allowed_root=root)
        yield
    finally:
        os.close(fd)
