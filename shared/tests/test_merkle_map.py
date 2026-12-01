"""Offline regression cases, authored but not run in the source-only handoff."""
from copy import deepcopy
import json
import os

import pytest

from localmaxxing_shared.merkle_map import ImmutableMerkleMap, MerkleMapError, verify_lookup


def test_frozen_root_inclusion_absence_and_changed_root(tmp_path):
    store = ImmutableMerkleMap(tmp_path)
    root = store.put_many("", {f"key-{i}": {"number": i} for i in range(80)})
    proof = store.proof(root, "key-20")
    assert verify_lookup(root, "key-20", proof) == {"number": 20}
    assert store.get(root, "absent") is None
    changed = store.put(root, "key-20", {"number": 120})
    assert store.get(root, "key-20") == {"number": 20}
    assert store.get(changed, "key-20") == {"number": 120}
    with pytest.raises(MerkleMapError):
        verify_lookup(changed, "key-20", proof)


def test_single_key_read_does_not_scan_history(tmp_path, monkeypatch):
    store = ImmutableMerkleMap(tmp_path)
    root = store.put_many("", {str(i): i for i in range(256)})
    original, reads = store._read, []
    def traced(key):
        reads.append(key)
        return original(key)
    monkeypatch.setattr(store, "_read", traced)
    assert store.get(root, "120") == 120
    assert len(reads) <= 66  # 64 hashed-key levels, leaf and value; no directory scan.


@pytest.mark.parametrize("alter", [
    lambda proof: proof.update(nodes=[]),
    lambda proof: proof.update(value=None),
    lambda proof: proof["nodes"].append(proof["nodes"][-1]),
    lambda proof: proof["value"].update(value={"changed": True}),
])
def test_incomplete_or_changed_proof_fails_closed(tmp_path, alter):
    store = ImmutableMerkleMap(tmp_path)
    root = store.put("", "key", {"old": True})
    proof = deepcopy(store.proof(root, "key"))
    alter(proof)
    with pytest.raises(MerkleMapError):
        verify_lookup(root, "key", proof)


def test_empty_map_has_a_provable_absence_without_disk(tmp_path):
    store = ImmutableMerkleMap(tmp_path)
    assert verify_lookup("", "key", store.proof("", "key")) is None
    assert not store.directory.exists()


@pytest.mark.parametrize("replacement", ["symlink", "hardlink", "directory", "fifo", "corrupt"])
def test_untrusted_objects_are_not_followed_or_overwritten(tmp_path, replacement):
    store = ImmutableMerkleMap(tmp_path)
    root = store.put("", "key", 1)
    path = store._path(root)
    original = path.read_bytes()
    path.unlink()  # Only an isolated test fixture, never a project action.
    target = tmp_path / "retained.json"
    target.write_bytes(original)
    if replacement == "symlink":
        path.symlink_to(target)
    elif replacement == "hardlink":
        os.link(target, path)
    elif replacement == "directory":
        path.mkdir()
    elif replacement == "fifo":
        os.mkfifo(path)
    else:
        path.write_text(json.dumps({"changed": True}))
    with pytest.raises((OSError, MerkleMapError)):
        store.get(root, "key")
    assert target.read_bytes() == original


def test_failed_batch_does_not_change_old_root(tmp_path, monkeypatch):
    store = ImmutableMerkleMap(tmp_path)
    root = store.put("", "old", True)
    put = store._put
    def unavailable(value):
        if value.get("kind") == "leaf":
            raise OSError("simulated disk failure before root publication")
        return put(value)
    monkeypatch.setattr(store, "_put", unavailable)
    with pytest.raises(OSError):
        store.put(root, "new", True)
    assert store.get(root, "old") is True
    assert store.get(root, "new") is None


def test_directory_durability_failure_never_returns_a_new_root(tmp_path, monkeypatch):
    store = ImmutableMerkleMap(tmp_path)
    root = store.put("", "old", True)
    def cannot_sync():
        raise OSError("simulated unsupported/damaged directory sync")
    monkeypatch.setattr(store, "_sync_ancestors", cannot_sync)
    with pytest.raises(OSError):
        store.put(root, "new", True)
    assert store.get(root, "old") is True
    assert store.get(root, "new") is None
