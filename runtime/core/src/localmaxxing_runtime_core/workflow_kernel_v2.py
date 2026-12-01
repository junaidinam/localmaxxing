"""Trusted v2 workflow ABI. Raw input is data; only validated state can commit."""
import json
from datetime import date

MAX_STATE_BYTES = 256 * 1024
MAX_RECORDS = 1000
MAX_PAGES = 180


def clone(value):
    return json.loads(json.dumps(value, allow_nan=False))


from workflow_input import validate_raw_input, validate_accepted_input, validate_environment


def validate_fields(record, fields):
    validate_accepted_input(record, fields)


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
    if behavior['kind'] == 'command':
        validate_raw_input(envelope['input'], behavior['input_fields'])
    else:
        validate_fields(envelope['input'], behavior['input_fields'])
    validate_environment(envelope['environment'])
    entities = {e['id']: e for e in definition['entities']}
    state, revisions, generation = read_state(services, behavior['collections'])
    for collection, rows in state.items():
        keys = set()
        for row in rows:
            validate_fields(row, entities[collection]['fields'])
            if row['id'] in keys:
                raise ValueError('workflow_duplicate_record')
            keys.add(row['id'])
    args = [clone(state), clone(envelope['input']), clone(envelope['environment'])]
    before = clone(args)
    if behavior['kind'] == 'command' and envelope['expected_generation'] != generation:
        result = {'ok': False, 'error': 'workflow_edit_conflict'}
    else:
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
        validate_fields(envelope['input'], behavior['input_fields'])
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
