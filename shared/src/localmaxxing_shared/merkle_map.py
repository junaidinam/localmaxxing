"""Immutable bounded-node map with verifiable inclusion/absence proofs.

The root digest is the commit pointer. Writes never replace existing objects;
interrupted writes may leave unreachable objects, never a partially changed map.
No background process, model call or authority decision lives in this module.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .atomic_state import atomic_write_json_state, StateConflictError

BUCKET_SIZE = 32
MAX_OBJECT_BYTES = 64 * 1024
MAX_FILE_BYTES = 256 * 1024
_SHA = re.compile(r"[0-9a-f]{64}")


class MerkleMapError(ValueError):
    pass


def canonical(value):
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError) as exc:
        raise MerkleMapError("history_object_invalid") from exc
    if len(raw) > MAX_OBJECT_BYTES:
        raise MerkleMapError("history_object_oversized")
    return raw


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _sha(value, *, optional=False):
    if optional and value == "":
        return value
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise MerkleMapError("history_digest_invalid")
    return value


def _key(value):
    if not isinstance(value, str) or not value or len(value.encode()) > 1024 or "\x00" in value:
        raise MerkleMapError("history_key_invalid")
    return hashlib.sha256(value.encode()).hexdigest()


def _node(value, prefix):
    if not isinstance(value, Mapping) or value.get("prefix") != prefix:
        raise MerkleMapError("history_node_invalid")
    if value.get("kind") == "leaf" and set(value) == {"kind", "prefix", "entries"}:
        entries = value["entries"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= BUCKET_SIZE:
            raise MerkleMapError("history_leaf_invalid")
        keys = []
        for row in entries:
            if not isinstance(row, list) or len(row) != 2:
                raise MerkleMapError("history_leaf_invalid")
            keys.append(_sha(row[0]))
            _sha(row[1])
            if not row[0].startswith(prefix):
                raise MerkleMapError("history_leaf_prefix_invalid")
        if keys != sorted(set(keys)):
            raise MerkleMapError("history_leaf_order_invalid")
    elif value.get("kind") == "branch" and set(value) == {"kind", "prefix", "children"}:
        children = value["children"]
        if not isinstance(children, dict) or not 1 <= len(children) <= 16 or len(prefix) >= 64:
            raise MerkleMapError("history_branch_invalid")
        for key, child in children.items():
            if not isinstance(key, str) or len(key) != 1 or key not in "0123456789abcdef":
                raise MerkleMapError("history_branch_invalid")
            _sha(child)
    else:
        raise MerkleMapError("history_node_invalid")
    return value


def verify_lookup(root_sha256, key, proof):
    """Effect-free validation used by reducers before trusting an old action."""
    target = _key(key)
    expected = _sha(root_sha256, optional=True)
    if not isinstance(proof, Mapping) or set(proof) != {"nodes", "value"}:
        raise MerkleMapError("history_lookup_proof_invalid")
    nodes = proof["nodes"]
    if not isinstance(nodes, list) or len(nodes) > 65:
        raise MerkleMapError("history_lookup_proof_invalid")
    prefix, value_digest = "", ""
    for index, node in enumerate(nodes):
        if not expected or digest(node) != expected:
            raise MerkleMapError("history_lookup_proof_changed")
        _node(node, prefix)
        if node["kind"] == "leaf":
            value_digest = dict(node["entries"]).get(target, "")
            expected = ""
        else:
            character = target[len(prefix)]
            expected = node["children"].get(character, "")
            prefix += character
        if not expected and index != len(nodes) - 1:
            raise MerkleMapError("history_lookup_proof_trailing_nodes")
    if expected:
        raise MerkleMapError("history_lookup_proof_incomplete")
    value = proof["value"]
    if not value_digest:
        if value is not None:
            raise MerkleMapError("history_lookup_proof_unexpected_value")
        return None
    if (not isinstance(value, Mapping) or set(value) != {"key", "value"}
            or value["key"] != key or digest(value) != value_digest):
        raise MerkleMapError("history_lookup_value_changed")
    return value["value"]


class ImmutableMerkleMap:
    def __init__(self, root: Path):
        self.root = Path(root).resolve(strict=True)
        from .project_maintenance import enter_project
        enter_project(self.root)
        self.directory = self.root / "runs/localmaxxing/history-objects/v1"
        self._pending_prefixes = set()

    def _path(self, key):
        selected = _sha(key)
        return self.directory / selected[:2] / (selected + ".json")

    def _read(self, key):
        path = self._path(key)
        with ExitStack() as stack:
            parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, parent)
            for part in path.relative_to(self.root).parts[:-1]:
                parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                stack.callback(os.close, parent)
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                    raise MerkleMapError("history_object_unsafe")
                raw = stream.read(MAX_FILE_BYTES + 1)
                after = os.fstat(stream.fileno())
                identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
                if identity(before) != identity(after) or identity(after) != identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)):
                    raise MerkleMapError("history_object_changed_during_read")
        if len(raw) > MAX_FILE_BYTES:
            raise MerkleMapError("history_object_oversized")
        def unique(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise MerkleMapError("history_object_duplicate_key")
                result[name] = value
            return result
        try:
            value = json.loads(raw, object_pairs_hook=unique)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise MerkleMapError("history_object_invalid") from exc
        if digest(value) != key:
            raise MerkleMapError("history_object_digest_changed")
        return value

    def _put(self, value):
        key = digest(value)
        path = self._path(key)
        self._pending_prefixes.add(key[:2])
        try:
            existing = self._read(key)
        except FileNotFoundError:
            current = self.root
            for name in path.parent.relative_to(self.root).parts:
                current /= name
                if current.is_symlink():
                    raise MerkleMapError("history_directory_unsafe")
                current.mkdir(exist_ok=True)
            # Reader/writer bounds match even for the formatted storage form.
            encoded = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
            if len(encoded.encode()) > MAX_FILE_BYTES:
                raise MerkleMapError("history_object_oversized")
            try:
                from .history_quota import reserve_object
                with reserve_object(self.root, path, len(encoded.encode())):
                    atomic_write_json_state(path, value, allowed_root=self.root, expect_missing=True)
            except StateConflictError:
                pass  # Another writer may have stored these exact immutable bytes.
            existing = self._read(key)
        if existing != value:
            raise MerkleMapError("history_object_conflict")
        return key

    def proof(self, root_sha256, key):
        target, current, prefix, nodes, value = _key(key), _sha(root_sha256, optional=True), "", [], None
        while current:
            node = _node(self._read(current), prefix)
            nodes.append(node)
            if node["kind"] == "leaf":
                selected = dict(node["entries"]).get(target)
                value = self._read(selected) if selected else None
                break
            character = target[len(prefix)]
            current = node["children"].get(character, "")
            prefix += character
        result = {"nodes": nodes, "value": value}
        verify_lookup(root_sha256, key, result)
        return result

    def get(self, root_sha256, key):
        return verify_lookup(root_sha256, key, self.proof(root_sha256, key))

    def _sync_ancestors(self):
        # Flush every touched prefix (including reused objects from an
        # interrupted write) and links to new storage directories before a
        # caller can durably publish the root in another file. An unsupported
        # directory fsync is an explicit failure, not claimed durability.
        with ExitStack() as stack:
            parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptors = [parent]
            stack.callback(os.close, parent)
            for part in self.directory.relative_to(self.root).parts:
                parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                descriptors.append(parent)
                stack.callback(os.close, parent)
            for prefix in sorted(self._pending_prefixes):
                descriptor = os.open(prefix, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            for descriptor in reversed(descriptors):
                os.fsync(descriptor)

    def put(self, root_sha256, key, value):
        return self.put_many(root_sha256, {key: value})

    def put_many(self, root_sha256, values):
        """Publish each changed trie node once, with a bounded input batch."""
        if not isinstance(values, Mapping) or len(values) > 256:
            raise MerkleMapError("history_batch_invalid")
        self._pending_prefixes = set()
        updates = {_key(key): self._put({"key": key, "value": value})
                   for key, value in values.items()}

        def build(entries, prefix):
            if len(entries) <= BUCKET_SIZE:
                return self._put({"kind": "leaf", "prefix": prefix, "entries": sorted(entries)})
            if len(prefix) >= 64:
                raise MerkleMapError("history_key_collision")
            groups = {}
            for entry in entries:
                groups.setdefault(entry[0][len(prefix)], []).append(entry)
            return self._put({"kind": "branch", "prefix": prefix, "children": {
                character: build(rows, prefix + character) for character, rows in groups.items()}})

        def insert(current, prefix, selected):
            if not selected:
                return current
            if not current:
                return build(list(map(list, selected.items())), prefix)
            node = _node(self._read(current), prefix)
            if node["kind"] == "leaf":
                entries = dict(node["entries"])
                entries.update(selected)
                return build([[key, value] for key, value in entries.items()], prefix)
            children = dict(node["children"])
            groups = {}
            for key, value in selected.items():
                groups.setdefault(key[len(prefix)], {})[key] = value
            for character, group in groups.items():
                children[character] = insert(children.get(character, ""), prefix + character, group)
            return self._put({"kind": "branch", "prefix": prefix, "children": children})
        selected_root = insert(_sha(root_sha256, optional=True), "", updates)
        if updates:
            self._sync_ancestors()
        return selected_root
