"""Shared workflow-authoring identity parsing and deterministic derivation.

Client request IDs are opaque idempotency tokens.  They are deliberately not
treated as Atlas identifiers: a stable, namespaced compiler ID is derived at
the shared boundary instead.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import re
from typing import Final


WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION: Final[int] = 1

_CLIENT_REQUEST_ID = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{7,127}",
    flags=re.ASCII,
)
_WORKFLOW_COMPILER_REQUEST_ID = re.compile(
    r"[a-z][a-z0-9]*(?:[._:-][a-z0-9]+)*",
    flags=re.ASCII,
)
_COMPILER_ID_DOMAIN: Final[bytes] = (
    b"localmaxxing.workflow-authoring.compiler-request-id.v1\x00"
)


class IdentifierError(ValueError):
    """A workflow-authoring identity field violates the shared protocol."""

    def __init__(self, reason: str, *, field: str) -> None:
        self.reason = reason
        self.field = field
        super().__init__(f"{reason}: {field}")


def parse_client_request_id(
    value: object,
    *,
    field: str = "client_request_id",
) -> str:
    """Return one exact opaque client token, without case or whitespace edits."""

    if not isinstance(value, str) or _CLIENT_REQUEST_ID.fullmatch(value) is None:
        raise IdentifierError("client_request_id_invalid", field=field)
    return value


def derive_workflow_compiler_request_id(
    value: object,
    *,
    field: str = "client_request_id",
) -> str:
    """Derive the canonical Atlas-safe ID for an opaque client request token."""

    client_request_id = parse_client_request_id(value, field=field)
    digest = hashlib.sha256(
        _COMPILER_ID_DOMAIN + client_request_id.encode("ascii")
    ).hexdigest()
    return f"workflow-{digest}"


def parse_workflow_compiler_request_id(
    value: object,
    *,
    field: str = "compiler_request_id",
) -> str:
    """Validate the lowercase Atlas identifier grammar and 128-byte bound."""

    if (
        not isinstance(value, str)
        or len(value) > 128
        or _WORKFLOW_COMPILER_REQUEST_ID.fullmatch(value) is None
    ):
        raise IdentifierError("compiler_request_id_invalid", field=field)
    return value


@dataclass(frozen=True, slots=True)
class WorkflowAuthoringIdentity:
    """Typed client and compiler identities for one authoring request."""

    client_request_id: str
    compiler_request_id: str
    protocol_version: int = WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION

    def __post_init__(self) -> None:
        client_request_id = parse_client_request_id(self.client_request_id)
        compiler_request_id = parse_workflow_compiler_request_id(
            self.compiler_request_id
        )
        if (
            type(self.protocol_version) is not int
            or self.protocol_version != WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION
        ):
            raise IdentifierError(
                "identity_protocol_version_unsupported",
                field="protocol_version",
            )
        expected = derive_workflow_compiler_request_id(client_request_id)
        if compiler_request_id != expected:
            raise IdentifierError(
                "compiler_request_id_mismatch",
                field="compiler_request_id",
            )

    @classmethod
    def from_client_request_id(
        cls,
        value: object,
        *,
        field: str = "client_request_id",
    ) -> "WorkflowAuthoringIdentity":
        """Create the current protocol identity from an admitted client token."""

        client_request_id = parse_client_request_id(value, field=field)
        return cls(
            client_request_id=client_request_id,
            compiler_request_id=derive_workflow_compiler_request_id(
                client_request_id
            ),
        )

    @classmethod
    def from_mapping(
        cls,
        value: object,
        *,
        allow_legacy_request_id: bool = True,
    ) -> "WorkflowAuthoringIdentity":
        """Read a new record or a legacy ``request_id`` record without mutation."""

        if not isinstance(value, Mapping):
            raise IdentifierError("identity_mapping_required", field="identity")

        if "client_request_id" in value:
            client_field = "client_request_id"
        elif allow_legacy_request_id and "request_id" in value:
            client_field = "request_id"
        else:
            raise IdentifierError(
                "client_request_id_invalid",
                field="client_request_id",
            )

        client_request_id = parse_client_request_id(
            value[client_field],
            field=client_field,
        )
        if "compiler_request_id" not in value:
            compiler_request_id = derive_workflow_compiler_request_id(
                client_request_id
            )
        else:
            compiler_request_id = parse_workflow_compiler_request_id(
                value["compiler_request_id"]
            )
        if "identity_protocol_version" in value:
            protocol_field = "identity_protocol_version"
            protocol_version_value = value[protocol_field]
            if (
                "protocol_version" in value
                and value["protocol_version"] != protocol_version_value
            ):
                raise IdentifierError(
                    "identity_protocol_version_conflict",
                    field=protocol_field,
                )
        elif "protocol_version" in value:
            protocol_field = "protocol_version"
            protocol_version_value = value[protocol_field]
        else:
            protocol_field = "identity_protocol_version"
            protocol_version_value = WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION
        if (
            type(protocol_version_value) is not int
            or protocol_version_value
            != WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION
        ):
            raise IdentifierError(
                "identity_protocol_version_unsupported",
                field=protocol_field,
            )
        return cls(
            client_request_id=client_request_id,
            compiler_request_id=compiler_request_id,
            protocol_version=protocol_version_value,
        )

    def to_dict(self) -> dict[str, object]:
        """Return the canonical data-only identity representation."""

        return {
            "identity_protocol_version": self.protocol_version,
            "client_request_id": self.client_request_id,
            "compiler_request_id": self.compiler_request_id,
        }
