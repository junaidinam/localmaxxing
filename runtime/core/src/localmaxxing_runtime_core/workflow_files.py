"""Root-confined file effects for LMXFlow.

The broker owns host paths and descriptors. Callers receive bounded bytes,
root-relative logical paths, and redacted digest receipts only.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
from uuid import uuid4

from .workflow_grants import WorkspaceGrantError, WorkspaceGrantV1


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_PARTS = frozenset(
    {".env", ".git", ".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519"}
)
_DIRECTORY_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


class WorkflowFileError(ValueError):
    """Stable file-broker failure."""

    def __init__(self, code: str, *, field: str = "") -> None:
        self.code = code
        self.field = field
        super().__init__(code if not field else f"{code}: {field}")


@dataclass(frozen=True)
class FileOperationReceipt:
    sequence: int
    operation: str
    path_token: str
    preimage_sha256: str | None
    result_sha256: str | None
    byte_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "sequence": self.sequence,
            "operation": self.operation,
            "path_token": self.path_token,
            "preimage_sha256": self.preimage_sha256,
            "result_sha256": self.result_sha256,
            "byte_count": self.byte_count,
        }


@dataclass(frozen=True)
class ListedFile:
    logical_path: str
    path_token: str
    size_bytes: int


@dataclass(frozen=True)
class FileListResult:
    files: tuple[ListedFile, ...]
    receipt: FileOperationReceipt


@dataclass(frozen=True)
class FileReadResult:
    content: bytes
    sha256: str
    receipt: FileOperationReceipt


@dataclass(frozen=True)
class TextReadResult:
    content: str
    sha256: str
    receipt: FileOperationReceipt


@dataclass(frozen=True)
class FileWriteResult:
    sha256: str
    receipt: FileOperationReceipt


def _relative_path(value: object, *, pattern: bool = False) -> str:
    if not isinstance(value, str) or not value or len(value) > 1_024:
        raise WorkflowFileError("file_path_invalid", field="path")
    if "\\" in value or "\x00" in value or value.startswith(("/", "~/", "//")):
        raise WorkflowFileError("file_path_unsafe", field="path")
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or len(path.parts) > 64:
        raise WorkflowFileError("file_path_unsafe", field="path")
    for part in path.parts:
        if part in {"", ".", ".."} or ":" in part:
            raise WorkflowFileError("file_path_unsafe", field="path")
        if part.casefold() in _RESERVED_PARTS:
            raise WorkflowFileError("file_sensitive_path_rejected", field="path")
        if not pattern and any(character in part for character in "*?[]{}"):
            raise WorkflowFileError("file_pattern_forbidden", field="path")
        if pattern and any(character in part for character in "[]{}"):
            raise WorkflowFileError("file_pattern_unsupported", field="path")
    return path.as_posix()


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _path_matches(path: str, pattern: str) -> bool:
    """Match POSIX path segments where `**` is the only recursive wildcard."""

    path_parts = PurePosixPath(path).parts
    pattern_parts = PurePosixPath(pattern).parts
    memo: dict[tuple[int, int], bool] = {}

    def match(pattern_index: int, path_index: int) -> bool:
        key = (pattern_index, path_index)
        if key in memo:
            return memo[key]
        if pattern_index == len(pattern_parts):
            result = path_index == len(path_parts)
        elif pattern_parts[pattern_index] == "**":
            result = match(pattern_index + 1, path_index) or (
                path_index < len(path_parts) and match(pattern_index, path_index + 1)
            )
        else:
            result = path_index < len(path_parts) and fnmatchcase(
                path_parts[path_index], pattern_parts[pattern_index]
            ) and match(pattern_index + 1, path_index + 1)
        memo[key] = result
        return result

    return match(0, 0)


def _regular(details: os.stat_result, field: str) -> None:
    if stat.S_ISLNK(details.st_mode):
        raise WorkflowFileError("file_symlink_rejected", field=field)
    if not stat.S_ISREG(details.st_mode):
        raise WorkflowFileError("file_special_rejected", field=field)
    if details.st_nlink != 1:
        raise WorkflowFileError("file_hardlink_rejected", field=field)


class WorkflowFileBroker:
    """Bounded, descriptor-relative file broker for one active grant."""

    def __init__(self, grant: WorkspaceGrantV1, *, workflow_sha256: str, now_ms: int | None = None) -> None:
        self._grant = grant
        self._workflow_sha256 = workflow_sha256
        self._operations = 0
        self._total_read_bytes = 0
        self._total_write_bytes = 0
        self._receipts: list[FileOperationReceipt] = []
        self._assert_grant(now_ms=now_ms)

    @property
    def operation_count(self) -> int:
        return self._operations

    @property
    def total_read_bytes(self) -> int:
        return self._total_read_bytes

    @property
    def total_write_bytes(self) -> int:
        return self._total_write_bytes

    def receipts(self) -> tuple[FileOperationReceipt, ...]:
        return tuple(self._receipts)

    def list_files(self, pattern: str, *, max_files: int | None = None) -> FileListResult:
        self._begin_operation()
        normalized = _relative_path(pattern, pattern=True)
        if normalized not in self._grant.read_patterns:
            raise WorkflowFileError("file_pattern_not_granted", field="pattern")
        ceiling = self._grant.file_limits.max_files_per_list
        if max_files is not None:
            if type(max_files) is not int or not 1 <= max_files <= ceiling:
                raise WorkflowFileError("file_list_limit_invalid", field="max_files")
            ceiling = max_files
        root_fd = self._open_root()
        try:
            files = self._list_from_root(root_fd, normalized, ceiling)
        finally:
            os.close(root_fd)
        material = [
            {"logical_path": item.logical_path, "path_token": item.path_token, "size_bytes": item.size_bytes}
            for item in files
        ]
        encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        receipt = self._record(
            "list",
            normalized,
            preimage=None,
            result=_sha256(encoded),
            byte_count=sum(item.size_bytes for item in files),
        )
        return FileListResult(tuple(files), receipt)

    def read_bytes(self, relative_path: str) -> FileReadResult:
        self._begin_operation()
        normalized = _relative_path(relative_path)
        self._require_granted(normalized, self._grant.read_patterns, "file_read_not_granted")
        remaining_total = self._grant.file_limits.max_total_read_bytes - self._total_read_bytes
        content = self._read_exact(normalized, remaining_total=remaining_total)
        self._total_read_bytes += len(content)
        digest = _sha256(content)
        receipt = self._record(
            "read", normalized, preimage=digest, result=digest, byte_count=len(content)
        )
        return FileReadResult(content, digest, receipt)

    def read_text(self, relative_path: str) -> TextReadResult:
        result = self.read_bytes(relative_path)
        try:
            content = result.content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise WorkflowFileError("file_text_invalid_utf8", field="path") from exc
        return TextReadResult(content, result.sha256, result.receipt)

    def create_bytes(self, relative_path: str, content: bytes) -> FileWriteResult:
        return self._write(
            relative_path,
            content,
            expected_preimage_sha256=None,
            replace_existing=False,
            allow_create_or_replace=False,
        )

    def create_or_replace_bytes(self, relative_path: str, content: bytes) -> FileWriteResult:
        """Atomically write a granted output without exposing its preimage.

        The broker may inspect an existing target to preserve atomic replacement
        and receipt integrity, but the caller receives no file content and does
        not need read authority for the output path.
        """

        return self._write(
            relative_path,
            content,
            expected_preimage_sha256=None,
            replace_existing=False,
            allow_create_or_replace=True,
        )

    def replace_bytes(
        self, relative_path: str, content: bytes, *, expected_preimage_sha256: str
    ) -> FileWriteResult:
        if not isinstance(expected_preimage_sha256, str) or not _SHA256.fullmatch(
            expected_preimage_sha256
        ):
            raise WorkflowFileError("file_preimage_digest_invalid", field="expected_preimage_sha256")
        return self._write(
            relative_path,
            content,
            expected_preimage_sha256=expected_preimage_sha256,
            replace_existing=True,
            allow_create_or_replace=False,
        )

    def create_text(self, relative_path: str, content: str) -> FileWriteResult:
        if not isinstance(content, str):
            raise WorkflowFileError("file_text_required", field="content")
        return self.create_bytes(relative_path, content.encode("utf-8"))

    def create_or_replace_text(self, relative_path: str, content: str) -> FileWriteResult:
        if not isinstance(content, str):
            raise WorkflowFileError("file_text_required", field="content")
        return self.create_or_replace_bytes(relative_path, content.encode("utf-8"))

    def replace_text(
        self, relative_path: str, content: str, *, expected_preimage_sha256: str
    ) -> FileWriteResult:
        if not isinstance(content, str):
            raise WorkflowFileError("file_text_required", field="content")
        return self.replace_bytes(
            relative_path,
            content.encode("utf-8"),
            expected_preimage_sha256=expected_preimage_sha256,
        )

    def _assert_grant(self, *, now_ms: int | None = None) -> None:
        try:
            self._grant.assert_active(self._workflow_sha256, now_ms=now_ms)
        except WorkspaceGrantError as exc:
            raise WorkflowFileError(exc.code, field=exc.field) from exc

    def _begin_operation(self) -> None:
        self._assert_grant()
        if self._operations >= self._grant.file_limits.max_operations:
            raise WorkflowFileError("file_operation_limit_exceeded")
        self._operations += 1

    def _open_root(self) -> int:
        try:
            descriptor = os.open(self._grant.root_path, _DIRECTORY_FLAGS)
        except OSError as exc:
            raise WorkflowFileError("file_root_unavailable") from exc
        details = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(details.st_mode)
            or details.st_dev != self._grant.root_device
            or details.st_ino != self._grant.root_inode
        ):
            os.close(descriptor)
            raise WorkflowFileError("grant_root_replaced", field="root_path")
        return descriptor

    @staticmethod
    def _open_directory(root_fd: int, parts: tuple[str, ...]) -> int:
        current = os.dup(root_fd)
        try:
            for component in parts:
                try:
                    child = os.open(component, _DIRECTORY_FLAGS, dir_fd=current)
                except OSError as exc:
                    raise WorkflowFileError("file_parent_unsafe", field="path") from exc
                details = os.fstat(child)
                if not stat.S_ISDIR(details.st_mode):
                    os.close(child)
                    raise WorkflowFileError("file_parent_unsafe", field="path")
                os.close(current)
                current = child
            return current
        except Exception:
            os.close(current)
            raise

    def _read_exact(self, normalized: str, *, remaining_total: int) -> bytes:
        parts = PurePosixPath(normalized).parts
        root_fd = self._open_root()
        try:
            parent_fd = self._open_directory(root_fd, tuple(parts[:-1]))
        finally:
            os.close(root_fd)
        try:
            name = parts[-1]
            try:
                before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError as exc:
                raise WorkflowFileError("file_missing", field="path") from exc
            except OSError as exc:
                raise WorkflowFileError("file_unreadable", field="path") from exc
            _regular(before, "path")
            if before.st_size > self._grant.file_limits.max_file_read_bytes:
                raise WorkflowFileError("file_read_limit_exceeded", field="path")
            if before.st_size > remaining_total:
                raise WorkflowFileError("file_total_read_limit_exceeded", field="path")
            try:
                descriptor = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
            except OSError as exc:
                raise WorkflowFileError("file_unreadable", field="path") from exc
            try:
                opened = os.fstat(descriptor)
                _regular(opened, "path")
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise WorkflowFileError("file_changed_during_open", field="path")
                chunks: list[bytes] = []
                remaining = self._grant.file_limits.max_file_read_bytes + 1
                while remaining:
                    chunk = os.read(descriptor, min(65_536, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
                content = b"".join(chunks)
                if len(content) > self._grant.file_limits.max_file_read_bytes:
                    raise WorkflowFileError("file_read_limit_exceeded", field="path")
                after = os.fstat(descriptor)
                if (
                    after.st_size != opened.st_size
                    or after.st_mtime_ns != opened.st_mtime_ns
                    or len(content) != after.st_size
                ):
                    raise WorkflowFileError("file_changed_during_read", field="path")
                return content
            finally:
                os.close(descriptor)
        finally:
            os.close(parent_fd)

    def _list_from_root(self, root_fd: int, pattern: str, ceiling: int) -> list[ListedFile]:
        parts = PurePosixPath(pattern).parts
        wildcard_index = next(
            (index for index, part in enumerate(parts) if "*" in part or "?" in part), len(parts)
        )
        if wildcard_index == len(parts):
            normalized = PurePosixPath(*parts).as_posix()
            try:
                content_details = self._stat_exact(root_fd, tuple(parts))
            except WorkflowFileError as exc:
                if exc.code == "file_missing":
                    return []
                raise
            _regular(content_details, normalized)
            return [
                ListedFile(normalized, self._path_token(normalized), content_details.st_size)
            ]
        static_parts = tuple(parts[:wildcard_index])
        directory_fd = self._open_directory(root_fd, static_parts)
        try:
            prefix = PurePosixPath(*static_parts).as_posix() if static_parts else ""
            results: list[ListedFile] = []
            scan_limit = min(100_000, max(1_000, self._grant.file_limits.max_files_per_list * 100))
            scanned = [0]
            self._walk(directory_fd, prefix, pattern, ceiling, scan_limit, scanned, results, depth=0)
            return sorted(results, key=lambda item: item.logical_path)
        finally:
            os.close(directory_fd)

    @staticmethod
    def _stat_exact(root_fd: int, parts: tuple[str, ...]) -> os.stat_result:
        if not parts:
            raise WorkflowFileError("file_path_invalid", field="path")
        parent_fd = WorkflowFileBroker._open_directory(root_fd, tuple(parts[:-1]))
        try:
            try:
                return os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError as exc:
                raise WorkflowFileError("file_missing", field="path") from exc
            except OSError as exc:
                raise WorkflowFileError("file_unreadable", field="path") from exc
        finally:
            os.close(parent_fd)

    def _walk(
        self,
        directory_fd: int,
        prefix: str,
        pattern: str,
        ceiling: int,
        scan_limit: int,
        scanned: list[int],
        results: list[ListedFile],
        *,
        depth: int,
    ) -> None:
        if depth > 32:
            raise WorkflowFileError("file_tree_too_deep")
        try:
            with os.scandir(directory_fd) as iterator:
                entries = []
                for entry in iterator:
                    scanned[0] += 1
                    if scanned[0] > scan_limit:
                        raise WorkflowFileError("file_scan_limit_exceeded")
                    entries.append(entry.name)
        except WorkflowFileError:
            raise
        except OSError as exc:
            raise WorkflowFileError("file_directory_unreadable") from exc
        for name in sorted(entries):
            logical = f"{prefix}/{name}" if prefix else name
            try:
                details = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as exc:
                raise WorkflowFileError("file_changed_during_list", field=logical) from exc
            if stat.S_ISLNK(details.st_mode):
                raise WorkflowFileError("file_symlink_rejected", field=logical)
            if stat.S_ISDIR(details.st_mode):
                try:
                    child = os.open(name, _DIRECTORY_FLAGS, dir_fd=directory_fd)
                except OSError as exc:
                    raise WorkflowFileError("file_parent_unsafe", field=logical) from exc
                try:
                    self._walk(
                        child,
                        logical,
                        pattern,
                        ceiling,
                        scan_limit,
                        scanned,
                        results,
                        depth=depth + 1,
                    )
                finally:
                    os.close(child)
                continue
            if not _path_matches(logical, pattern):
                continue
            _regular(details, logical)
            if len(results) >= ceiling:
                raise WorkflowFileError("file_list_limit_exceeded")
            results.append(ListedFile(logical, self._path_token(logical), details.st_size))

    def _write(
        self,
        relative_path: str,
        content: bytes,
        *,
        expected_preimage_sha256: str | None,
        replace_existing: bool,
        allow_create_or_replace: bool,
    ) -> FileWriteResult:
        self._begin_operation()
        normalized = _relative_path(relative_path)
        self._require_granted(normalized, self._grant.write_patterns, "file_write_not_granted")
        if not isinstance(content, bytes):
            raise WorkflowFileError("file_bytes_required", field="content")
        if len(content) > self._grant.file_limits.max_file_write_bytes:
            raise WorkflowFileError("file_write_limit_exceeded", field="content")
        if self._total_write_bytes + len(content) > self._grant.file_limits.max_total_write_bytes:
            raise WorkflowFileError("file_total_write_limit_exceeded")
        parts = PurePosixPath(normalized).parts
        root_fd = self._open_root()
        try:
            parent_fd = self._open_directory(root_fd, tuple(parts[:-1]))
        finally:
            os.close(root_fd)
        temporary_name: str | None = None
        preimage: str | None = None
        try:
            name = parts[-1]
            before: os.stat_result | None
            try:
                before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                before = None
            except OSError as exc:
                raise WorkflowFileError("file_unreadable", field="path") from exc
            replacing = replace_existing or (allow_create_or_replace and before is not None)
            if replacing:
                if before is None:
                    raise WorkflowFileError("file_missing", field="path")
                _regular(before, "path")
                if before.st_size > self._grant.file_limits.max_file_read_bytes:
                    raise WorkflowFileError("file_read_limit_exceeded", field="path")
                preimage_content = self._read_at(parent_fd, name, before)
                preimage = _sha256(preimage_content)
                if replace_existing and preimage != expected_preimage_sha256:
                    raise WorkflowFileError("file_preimage_mismatch", field="path")
            elif before is not None:
                if stat.S_ISLNK(before.st_mode):
                    raise WorkflowFileError("file_symlink_rejected", field="path")
                raise WorkflowFileError("file_exists", field="path")

            temporary_name = f".lmxflow-{uuid4().hex}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                descriptor = os.open(temporary_name, flags, 0o600, dir_fd=parent_fd)
            except OSError as exc:
                raise WorkflowFileError("file_stage_failed", field="path") from exc
            try:
                view = memoryview(content)
                written = 0
                while written < len(content):
                    written += os.write(descriptor, view[written:])
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

            if replacing:
                assert before is not None
                try:
                    current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                except OSError as exc:
                    raise WorkflowFileError("file_preimage_changed", field="path") from exc
                _regular(current, "path")
                if (
                    current.st_dev,
                    current.st_ino,
                    current.st_size,
                    current.st_mtime_ns,
                ) != (
                    before.st_dev,
                    before.st_ino,
                    before.st_size,
                    before.st_mtime_ns,
                ):
                    raise WorkflowFileError("file_preimage_changed", field="path")
                os.replace(
                    temporary_name,
                    name,
                    src_dir_fd=parent_fd,
                    dst_dir_fd=parent_fd,
                )
                temporary_name = None
            else:
                try:
                    os.link(
                        temporary_name,
                        name,
                        src_dir_fd=parent_fd,
                        dst_dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
                except FileExistsError as exc:
                    raise WorkflowFileError("file_exists", field="path") from exc
                except OSError as exc:
                    raise WorkflowFileError("file_create_failed", field="path") from exc
                os.unlink(temporary_name, dir_fd=parent_fd)
                temporary_name = None
            try:
                os.fsync(parent_fd)
            except OSError:
                pass
            final_details = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            _regular(final_details, "path")
            result_content = self._read_at(parent_fd, name, final_details)
            result = _sha256(result_content)
            expected_result = _sha256(content)
            if result != expected_result:
                raise WorkflowFileError("file_result_mismatch", field="path")
            self._total_write_bytes += len(content)
            operation = "replace" if replacing else "create"
            receipt = self._record(
                operation,
                normalized,
                preimage=preimage,
                result=result,
                byte_count=len(content),
            )
            return FileWriteResult(result, receipt)
        except OSError as exc:
            raise WorkflowFileError("file_write_failed", field="path") from exc
        finally:
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name, dir_fd=parent_fd)
                except OSError:
                    pass
            os.close(parent_fd)

    def _read_at(self, parent_fd: int, name: str, expected: os.stat_result) -> bytes:
        try:
            descriptor = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            raise WorkflowFileError("file_unreadable", field="path") from exc
        try:
            opened = os.fstat(descriptor)
            _regular(opened, "path")
            if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
                raise WorkflowFileError("file_changed_during_open", field="path")
            chunks: list[bytes] = []
            remaining = max(
                self._grant.file_limits.max_file_read_bytes,
                self._grant.file_limits.max_file_write_bytes,
            ) + 1
            while remaining:
                chunk = os.read(descriptor, min(65_536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
            if len(content) != opened.st_size:
                raise WorkflowFileError("file_changed_during_read", field="path")
            return content
        finally:
            os.close(descriptor)

    @staticmethod
    def _require_granted(path: str, patterns: tuple[str, ...], code: str) -> None:
        if not any(_path_matches(path, pattern) for pattern in patterns):
            raise WorkflowFileError(code, field="path")

    def _path_token(self, path: str) -> str:
        material = f"{self._grant.grant_id}\0{self._grant.root_token}\0{path}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def _record(
        self,
        operation: str,
        path: str,
        *,
        preimage: str | None,
        result: str | None,
        byte_count: int,
    ) -> FileOperationReceipt:
        receipt = FileOperationReceipt(
            sequence=len(self._receipts) + 1,
            operation=operation,
            path_token=self._path_token(path),
            preimage_sha256=preimage,
            result_sha256=result,
            byte_count=byte_count,
        )
        self._receipts.append(receipt)
        return receipt


__all__ = [
    "FileListResult",
    "FileOperationReceipt",
    "FileReadResult",
    "FileWriteResult",
    "ListedFile",
    "TextReadResult",
    "WorkflowFileBroker",
    "WorkflowFileError",
]
