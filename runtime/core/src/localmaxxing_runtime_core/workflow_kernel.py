"""Trusted workflow ABI. Models implement data functions, never these effects."""
import json
from datetime import date

MAX_STATE_BYTES = 256 * 1024
MAX_RECORDS = 1000
MAX_PAGES = 180


def clone(value):
    return json.loads(json.dumps(value, allow_nan=False))


def validate_fields(record, fields):
    if not isinstance(record, dict) or set(record) - {f['id'] for f in fields}:
        raise ValueError('workflow_record_fields_invalid')
    for field in fields:
        key = field['id']
        if key not in record:
            if field['required']:
                raise ValueError('workflow_required_field:' + key)
            continue
        value, kind = record[key], field['type']
        if kind in ('string', 'date'):
            if not isinstance(value, str) or len(value.encode()) > 4000 or '\x00' in value:
                raise ValueError('workflow_text_invalid:' + key)
            if field['required'] and not value.strip():
                raise ValueError('workflow_required_field:' + key)
            if kind == 'date' and (date.fromisoformat(value).isoformat() != value or len(value) != 10):
                raise ValueError('workflow_date_invalid:' + key)
        elif kind == 'integer':
            if type(value) is not int or abs(value) > 9007199254740991:
                raise ValueError('workflow_integer_invalid:' + key)
        elif kind == 'boolean' and type(value) is not bool:
            raise ValueError('workflow_boolean_invalid:' + key)


def read_state(services, collections):
    read = services['records']['read']
    pages = 0
    for _ in range(3):
        head = read('get', {'collection': 'kernel_meta', 'key': 'head'})
        generation = head['revision'] if head else 0
        state, revisions, total = {}, {}, 0
        for collection in collections:
            cursor, state[collection], revisions[collection] = None, [], {}
            while True:
                pages += 1
                if pages > MAX_PAGES:
                    raise ValueError('workflow_state_host_call_limit')
                page = read('scan_page_v1', {'collection': collection, 'cursor': cursor,
                                           'limit': 100, 'max_bytes': 16384})
                if page['generation'] != generation:
                    break
                for row in page['rows']:
                    state[collection].append(row['record'])
                    revisions[collection][row['key']] = row['revision']
                    total += 1
                if total > MAX_RECORDS or len(json.dumps(state).encode()) > MAX_STATE_BYTES:
                    raise ValueError('workflow_state_capacity')
                cursor = page['next_cursor']
                if cursor is None:
                    break
            if page['generation'] != generation:
                break
        final = read('get', {'collection': 'kernel_meta', 'key': 'head'})
        if (final['revision'] if final else 0) == generation and page['generation'] == generation:
            return state, revisions, generation
    raise ValueError('workflow_state_conflict')


def handle_workflow(request, services, definition, functions):
    params, method = request['params'], request['method']
    if method not in ('workflow.execute', 'workflow.query'):
        raise ValueError('workflow_method_invalid')
    envelope = params.get('_workflow')
    if not isinstance(envelope, dict):
        raise ValueError('workflow_host_envelope_required')
    behavior = next((b for b in definition['behaviors'] if b['id'] == envelope['behavior']), None)
    if behavior is None or behavior['id'] not in functions:
        return {'ok': False, 'error': 'workflow_behavior_not_implemented'}
    if (behavior['kind'] == 'command') != (method == 'workflow.execute'):
        raise ValueError('workflow_effect_class_invalid')
    validate_fields(envelope['input'], behavior['input_fields'])
    entities = {e['id']: e for e in definition['entities']}
    state, revisions, generation = read_state(services, behavior['collections'])
    args = [clone(state), clone(envelope['input']), clone(envelope['environment'])]
    before = clone(args)
    result = functions[behavior['id']](*args)
    if args != before:
        raise ValueError('workflow_input_mutation')
    result = clone(result)
    if behavior['kind'] == 'query':
        if not isinstance(result, dict) or len(json.dumps(result).encode()) > 24000:
            raise ValueError('workflow_view_capacity')
        return {'ok': True, 'view': result, 'state_generation': generation}
    if not isinstance(result, dict) or type(result.get('ok')) is not bool:
        raise ValueError('workflow_outcome_invalid')
    if not result['ok']:
        if set(result) != {'ok', 'error'} or not isinstance(result['error'], str) or len(result['error']) > 1000:
            raise ValueError('workflow_error_invalid')
        next_state = state
    else:
        if set(result) != {'ok', 'state'} or not isinstance(result['state'], dict) or set(result['state']) != set(state):
            raise ValueError('workflow_state_schema_invalid')
        next_state = result['state']
    if len(json.dumps(next_state).encode()) > MAX_STATE_BYTES:
        raise ValueError('workflow_state_capacity')
    operations = []
    total = 0
    for collection, rows in next_state.items():
        if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
            raise ValueError('workflow_state_capacity')
        total += len(rows)
        if total > MAX_RECORDS:
            raise ValueError('workflow_state_capacity')
        keyed = {}
        for row in rows:
            validate_fields(row, entities[collection]['fields'])
            key = row['id']
            if key in keyed:
                raise ValueError('workflow_duplicate_record')
            keyed[key] = row
        previous = {row['id']: row for row in state[collection]}
        for key in sorted(set(previous) | set(keyed)):
            if key in keyed and previous.get(key) != keyed[key]:
                operations.append({'operation': 'put', 'collection': collection, 'key': key,
                    'record': keyed[key], 'expected_revision': revisions[collection].get(key, 0)})
            elif key not in keyed:
                operations.append({'operation': 'delete', 'collection': collection, 'key': key,
                                   'expected_revision': revisions[collection][key]})
    if len(operations) > 99:
        raise ValueError('workflow_atomic_capacity')
    operations.append({'operation': 'put', 'collection': 'kernel_meta', 'key': 'head',
        'record': {'id': 'head', 'generation': generation + 1}, 'expected_revision': generation})
    outcome = {'ok': result['ok'], 'state_generation': generation + 1}
    if not result['ok']:
        outcome['error'] = result['error']
    return services['records']['mutate']('kernel_commit_v1', {'operations': operations, 'outcome': outcome})
