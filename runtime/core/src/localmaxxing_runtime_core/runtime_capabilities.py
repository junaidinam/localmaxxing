from __future__ import annotations

"""Default-deny Runtime capability broker for generated WebViews."""

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Callable, Mapping
from uuid import uuid4


RUNTIME_CAPABILITY_PROTOCOL_VERSION = 1
MAX_CAPABILITY_REQUEST_BYTES = 1_048_576
MAX_CAPABILITY_RESPONSE_BYTES = 1_048_576
MAX_SESSION_RECEIPTS = 10_000
_REQUEST_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_IDENTITY = re.compile(r"^runtime-app-[0-9a-f]{64}$")
_OPERATIONS = {
    "managed-data": frozenset(
        {
            "backup",
            "delete",
            "export",
            "get",
            "list",
            "put",
            "query",
            "restore",
            "transaction",
        }
    ),
}


class RuntimeCapabilityError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class RuntimeCapabilitySession:
    session_id: str
    effective_app_identity: str
    artifact_sha256: str
    grants: tuple[str, ...]


@dataclass(frozen=True)
class RuntimeCapabilityReceipt:
    request_id: str
    capability: str
    operation: str
    request_sha256: str
    outcome: str
    response_sha256: str


Handler = Callable[[str, Mapping[str, Any]], Any]


class RuntimeCapabilityBroker:
    def __init__(
        self,
        *,
        effective_app_identity: str,
        artifact_sha256: str,
        grants: tuple[str, ...],
        handlers: Mapping[str, Handler],
    ) -> None:
        if not _IDENTITY.fullmatch(effective_app_identity):
            raise RuntimeCapabilityError("runtime_identity_invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
            raise RuntimeCapabilityError("artifact_digest_invalid")
        if len(grants) != len(set(grants)) or any(
            grant not in _OPERATIONS for grant in grants
        ):
            raise RuntimeCapabilityError("capability_grant_invalid")
        if set(handlers) - set(grants):
            raise RuntimeCapabilityError("ungranted_handler_forbidden")
        self._identity = effective_app_identity
        self._artifact_sha256 = artifact_sha256
        self._grants = tuple(sorted(grants))
        self._handlers = dict(handlers)
        self._sessions: dict[str, RuntimeCapabilitySession] = {}
        self._receipts: list[RuntimeCapabilityReceipt] = []

    def open_session(self) -> RuntimeCapabilitySession:
        session = RuntimeCapabilitySession(
            session_id=f"runtime-session-{uuid4().hex}",
            effective_app_identity=self._identity,
            artifact_sha256=self._artifact_sha256,
            grants=self._grants,
        )
        self._sessions[session.session_id] = session
        return session

    def close_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

    def invoke(
        self,
        session_id: str,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        session = self._sessions.get(session_id)
        if session is None:
            raise RuntimeCapabilityError("LMXAPP-E-DATA-SESSION")
        encoded = _json_bytes(request)
        if len(encoded) > MAX_CAPABILITY_REQUEST_BYTES:
            raise RuntimeCapabilityError("LMXAPP-E-DATA-QUOTA")
        expected_fields = {
            "protocol_version",
            "request_id",
            "capability",
            "operation",
            "payload",
        }
        if set(request) != expected_fields:
            raise RuntimeCapabilityError("capability_request_fields_invalid")
        if request.get("protocol_version") != RUNTIME_CAPABILITY_PROTOCOL_VERSION:
            raise RuntimeCapabilityError("capability_protocol_unsupported")
        request_id = request.get("request_id")
        capability = request.get("capability")
        operation = request.get("operation")
        payload = request.get("payload")
        if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
            raise RuntimeCapabilityError("capability_request_id_invalid")
        if not isinstance(capability, str) or capability not in session.grants:
            raise RuntimeCapabilityError("LMXAPP-E-DATA-CAPABILITY")
        if (
            not isinstance(operation, str)
            or operation not in _OPERATIONS[capability]
        ):
            raise RuntimeCapabilityError("LMXAPP-E-DATA-CAPABILITY")
        if not isinstance(payload, dict):
            raise RuntimeCapabilityError("capability_payload_invalid")
        handler = self._handlers.get(capability)
        if handler is None:
            raise RuntimeCapabilityError("LMXAPP-E-DATA-CAPABILITY")
        request_digest = hashlib.sha256(encoded).hexdigest()
        try:
            result = handler(operation, payload)
            response = {
                "protocol_version": RUNTIME_CAPABILITY_PROTOCOL_VERSION,
                "request_id": request_id,
                "ok": True,
                "result": result,
                "error": None,
            }
            outcome = "ok"
        except RuntimeCapabilityError as exc:
            response = {
                "protocol_version": RUNTIME_CAPABILITY_PROTOCOL_VERSION,
                "request_id": request_id,
                "ok": False,
                "result": None,
                "error": exc.code,
            }
            outcome = exc.code
        response_bytes = _json_bytes(response)
        if len(response_bytes) > MAX_CAPABILITY_RESPONSE_BYTES:
            raise RuntimeCapabilityError("LMXAPP-E-DATA-QUOTA")
        self._receipts.append(
            RuntimeCapabilityReceipt(
                request_id=request_id,
                capability=capability,
                operation=operation,
                request_sha256=request_digest,
                outcome=outcome,
                response_sha256=hashlib.sha256(response_bytes).hexdigest(),
            )
        )
        if len(self._receipts) > MAX_SESSION_RECEIPTS:
            self._receipts = self._receipts[-MAX_SESSION_RECEIPTS:]
        return response

    def receipts(self) -> tuple[RuntimeCapabilityReceipt, ...]:
        return tuple(self._receipts)


def _json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RuntimeCapabilityError("capability_json_invalid") from exc


__all__ = [
    "RUNTIME_CAPABILITY_PROTOCOL_VERSION",
    "RuntimeCapabilityBroker",
    "RuntimeCapabilityError",
    "RuntimeCapabilityReceipt",
    "RuntimeCapabilitySession",
]
