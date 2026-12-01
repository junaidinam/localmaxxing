"""Runtime-owned durable business command ingress for the kernel profile."""
import ast
from datetime import datetime
import hashlib
import json
from importlib.resources import files
import re


def handler_source(identifiers, version=1):
    if type(version) is not int or version not in (1, 2):
        raise ValueError('workflow_input_profile_invalid')
    identifiers = sorted(identifiers)
    if len(identifiers) > 16 or any(not re.fullmatch('[a-z][a-z0-9_]{0,47}', name) for name in identifiers):
        raise ValueError('workflow_handler_registry_invalid')
    imports = '\n'.join('from domain_' + name + ' import ' + name for name in identifiers)
    registry = '{' + ','.join(repr(name) + ':' + name for name in identifiers) + '}'
    return (('# Trusted workflow dispatcher v2\n' if version == 2 else '') +
        'import json\nfrom kernel import handle_workflow\nfrom workflow_definition import WORKFLOW_JSON\n' +
        imports + '\nDEFINITION = json.loads(WORKFLOW_JSON)\nFUNCTIONS = ' + registry +
        '\ndef handle(request, services):\n    return handle_workflow(request, services, DEFINITION, FUNCTIONS)\n')


def attest_sources(sources):
    """An exact trusted dispatcher makes host-observed method use meaningful."""
    from .workflow_kernel_catalog import attest
    definition, _ = sealed_definition(sources)
    version = attest(sources, definition)
    identifiers = [path[len('handler/domain_'):-3] for path in sources if path.startswith('handler/domain_') and path.endswith('.py')]
    if sources.get('handler/handler.py') != handler_source(identifiers, version).encode():
        raise ValueError('workflow_dispatcher_identity_changed')
    from localmaxxing_lmxapp.workflow_source import validate_source
    for name in identifiers:
        validate_source(sources['handler/domain_' + name + '.py'].decode(), name)
    return {name: hashlib.sha256(sources['handler/domain_' + name + '.py']).hexdigest() for name in identifiers}


def sealed_definition(sources):
    raw = sources.get('handler/workflow_definition.py')
    if raw is None:
        raise ValueError('workflow_sealed_definition_missing')
    tree = ast.parse(raw.decode())
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign)
            or len(tree.body[0].targets) != 1 or not isinstance(tree.body[0].targets[0], ast.Name)
            or tree.body[0].targets[0].id != 'WORKFLOW_JSON'):
        raise ValueError('workflow_sealed_definition_invalid')
    text = ast.literal_eval(tree.body[0].value)
    if not isinstance(text, str) or len(text.encode()) > 64000:
        raise ValueError('workflow_sealed_definition_limit')
    value = json.loads(text)
    if type(value.get('version')) is not int or value['version'] not in (7, 9) or not isinstance(value.get('entities'), list) or not isinstance(value.get('behaviors'), list):
        raise ValueError('workflow_sealed_definition_invalid')
    return value, hashlib.sha256(text.encode()).hexdigest()


def envelope(definition, digest, params, *, kind, identifier, unix_milliseconds=None):
    from .workflow_kernel_catalog import profile
    raw = profile(definition) == 2
    keys = {'behavior', 'input', 'expected_generation'} if raw and kind == 'command' else {'behavior', 'input'}
    if not isinstance(params, dict) or set(params) != keys or not isinstance(params['input'], dict):
        raise ValueError('workflow_input_invalid')
    if raw and kind == 'command' and (type(params['expected_generation']) is not int or not 0 <= params['expected_generation'] <= 2**53 - 1):
        raise ValueError('workflow_expected_generation_invalid')
    behavior = next((b for b in definition['behaviors'] if b['id'] == params['behavior']), None)
    if behavior is None or behavior['kind'] != kind:
        raise ValueError('workflow_behavior_unbound')
    from .workflow_kernel import validate_fields
    if raw:
        from localmaxxing_lmxapp.workflow_input import validate_raw_input, validate_accepted_input
        (validate_raw_input if kind == 'command' else validate_accepted_input)(params['input'], behavior['input_fields'])
    else:
        validate_fields(params['input'], behavior['input_fields'])
    if len(json.dumps(params, allow_nan=False).encode()) > 28000:
        raise ValueError('workflow_input_limit')
    # Business due dates and calendar-month totals follow the user's local
    # calendar, while the instant remains a Unix timestamp. Re-evaluate the
    # local offset on every call so DST and timezone changes cannot stale it.
    now = (datetime.now().astimezone() if unix_milliseconds is None
           else datetime.fromtimestamp(unix_milliseconds / 1000).astimezone())
    return {'behavior': behavior['id'], 'input': params['input'], 'collections': behavior['collections'],
            **({'expected_generation': params['expected_generation']} if raw and kind == 'command' else {}),
            'definition_sha256': digest,
            'environment': {'id': identifier(), 'today': now.date().isoformat(),
                            'unix_milliseconds': int(now.timestamp() * 1000)}}
