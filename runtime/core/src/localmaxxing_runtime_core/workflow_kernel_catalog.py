"""Closed trusted kernel catalog. Retained v1 bytes are never reinterpreted."""
import hashlib
from importlib.resources import files


def profile(definition):
    version = definition.get('version')
    if type(version) is not int or version not in (7, 9):
        raise ValueError('workflow_sealed_definition_invalid')
    return 2 if version == 9 else 1


def sources(version):
    if type(version) is not int or version not in (1, 2):
        raise ValueError('workflow_input_profile_invalid')
    root = files('localmaxxing_runtime_core')
    result = {'kernel.py': root.joinpath('workflow_kernel.py' if version == 1 else 'workflow_kernel_v2.py').read_bytes()}
    if version == 2:
        result['workflow_input.py'] = files('localmaxxing_lmxapp').joinpath('workflow_input.py').read_bytes()
    return result


def kernel_digest(version):
    return hashlib.sha256(sources(version)['kernel.py']).hexdigest()


def attest(supplied, definition):
    version = profile(definition)
    if any(supplied.get('handler/' + name) != raw for name, raw in sources(version).items()):
        raise ValueError('workflow_kernel_identity_changed')
    if version == 1 and 'handler/workflow_input.py' in supplied:
        raise ValueError('workflow_kernel_identity_changed')
    return version
