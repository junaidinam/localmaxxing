"""LocalMaxxing Runtime document-host core."""

__version__ = "0.1.0"

from .runtime_trust import (
    MANAGED_PROFILE,
    PYTHON_PROFILE,
    STATIC_PROFILE,
    RuntimePackageEvidence,
    RuntimeTrustDecision,
    evaluate_runtime_trust,
)
from .runtime_update_policy import (
    RuntimeUpdateDecision,
    RuntimeUpdateMetadata,
    evaluate_runtime_update,
)
from .outcome_activation import (
    OutcomeActivation,
    OutcomeActivationArtifact,
    OutcomeActivationError,
    prepare_outcome_activation,
)
from .generated_app_open import (
    GeneratedAppLaunchProof,
    GeneratedAppOpenError,
    GeneratedAppOpenResult,
    open_generated_app,
    read_generated_app_launch_proof,
    wait_for_generated_app_launch_proof,
)

__all__ = [
    "MANAGED_PROFILE",
    "PYTHON_PROFILE",
    "STATIC_PROFILE",
    "RuntimePackageEvidence",
    "RuntimeTrustDecision",
    "RuntimeUpdateDecision",
    "RuntimeUpdateMetadata",
    "evaluate_runtime_trust",
    "evaluate_runtime_update",
    "OutcomeActivation",
    "OutcomeActivationArtifact",
    "OutcomeActivationError",
    "prepare_outcome_activation",
    "GeneratedAppLaunchProof",
    "GeneratedAppOpenError",
    "GeneratedAppOpenResult",
    "open_generated_app",
    "read_generated_app_launch_proof",
    "wait_for_generated_app_launch_proof",
]
