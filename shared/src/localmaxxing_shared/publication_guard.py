"""Cross-process public-document exclusion, independent of Atlas and Runtime.

The journal reservation survives an unlocked scheduler turn or a crashed owner.
Only trusted publication entrypoints may adopt its token. File locking alone
does not grant permission to replace a document reserved for native proof.
"""
from contextlib import contextmanager
from functools import wraps
import hashlib
import json
import inspect
from pathlib import Path
import threading

from filelock import FileLock, Timeout

from .project_layout import ProjectLayout
from .atomic_state import read_json_state

JOURNAL = 'runs/localmaxxing/checkpoints/publication.json'
_locks = {}
_registry = threading.Lock()
_authority = threading.local()


def root_of(value):
    if isinstance(value, (str, Path)):
        return value
    if hasattr(value, 'store'):
        return value.store.root
    return getattr(value, 'control_root', getattr(value, 'root', value))


def token(transaction):
    value = [transaction.get('run_id'), (transaction.get('package') or {}).get('artifact_sha256'),
             transaction.get('parent_sha256'), transaction.get('publication_generation', 0)]
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


@contextmanager
def guard(root):
    layout = ProjectLayout.from_root(root)
    path = layout.resolve('runs/localmaxxing/publications/.effect.lock')
    path.parent.mkdir(parents=True, exist_ok=True)
    # Resolve again after creation, including rejecting substituted symlinks.
    layout.resolve('runs/localmaxxing/publications/.effect.lock')
    with _registry:
        lock = _locks.setdefault(str(path), FileLock(str(path)))
    try:
        with lock.acquire(timeout=0):
            layout.resolve('runs/localmaxxing/publications/.effect.lock')
            yield
    except Timeout as exc:
        raise ValueError('public_document_effect_owned') from exc


@contextmanager
def authority(root, transaction):
    key = str(Path(root).resolve())
    previous = getattr(_authority, 'tokens', {})
    _authority.tokens = {**previous, key: token(transaction)}
    try:
        yield
    finally:
        _authority.tokens = previous


def check_reservation(root):
    layout = ProjectLayout.from_root(root)
    try:
        row = read_json_state(layout.resolve(JOURNAL), allowed_root=layout.root)
    except FileNotFoundError:
        return
    if not isinstance(row, dict):
        raise ValueError('public_document_reservation_invalid')
    if row.get('status') in {'prepared', 'pending_public_verification'}:
        if getattr(_authority, 'tokens', {}).get(str(layout.root)) != token(row):
            raise ValueError('public_document_reserved_for_verification')


def guarded(function):
    """Acquire before a public writer's existing checkpoint/source/run locks."""
    @wraps(function)
    def invoke(*args, **kwargs):
        first = args[0] if args else kwargs[next(iter(inspect.signature(function).parameters))]
        with guard(root_of(first)):
            return function(*args, **kwargs)
    return invoke
