"""Authority-free shared contracts for the LocalMaxxing product family."""

from .atomic_state import (
    AtomicStateError,
    StateConflictError,
    StateDecodeError,
    StateValidationError,
    StateWriteError,
    UnsafeStatePathError,
    atomic_write_json_state,
    json_state_sha256,
    read_json_state,
)
from .identifiers import (
    WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION,
    IdentifierError,
    WorkflowAuthoringIdentity,
    derive_workflow_compiler_request_id,
    parse_client_request_id,
    parse_workflow_compiler_request_id,
)
from .paths import (
    generated_app_cache_root,
    generated_app_data_root,
    generated_app_runtime_root,
)
from .project_layout import (
    PROJECT_CONFIG_FILENAME,
    PROJECT_LAYOUT_VERSION,
    PROJECT_ROOT_MARKERS,
    ProjectLayout,
    ProjectLayoutError,
    discover_project_root,
)

__version__ = "0.1.0"

__all__ = [
    "AtomicStateError",
    "IdentifierError",
    "PROJECT_CONFIG_FILENAME",
    "PROJECT_LAYOUT_VERSION",
    "PROJECT_ROOT_MARKERS",
    "ProjectLayout",
    "ProjectLayoutError",
    "StateConflictError",
    "StateDecodeError",
    "StateValidationError",
    "StateWriteError",
    "UnsafeStatePathError",
    "WORKFLOW_AUTHORING_IDENTITY_PROTOCOL_VERSION",
    "WorkflowAuthoringIdentity",
    "atomic_write_json_state",
    "discover_project_root",
    "derive_workflow_compiler_request_id",
    "generated_app_cache_root",
    "generated_app_data_root",
    "generated_app_runtime_root",
    "json_state_sha256",
    "parse_client_request_id",
    "parse_workflow_compiler_request_id",
    "read_json_state",
]
