"""Pure v2 input grammar, also bundled verbatim into the trusted guest kernel.

Raw command values are data, never record or execution authority. Accepted
inputs and persisted records retain the strict v1 field invariants.
"""
import json
from datetime import date


class WorkflowInputError(ValueError):
    def __init__(self, code, pointer, expected, observed):
        self.args = (code,)
        self.diagnostic = {'reason': code, 'instance_pointer': pointer,
                           'expected': expected, 'observed': observed,
                           'next_action': 'correct_exact_contract_field'}


def _fail(code, pointer, expected, value):
    observed = ('null' if value is None else
                {str: 'string', int: 'integer', float: 'number', bool: 'boolean',
                 dict: 'object', list: 'array'}.get(type(value), 'non_json'))
    raise WorkflowInputError(code, pointer, expected, observed)


def validate_raw_input(value, fields, pointer=''):
    if not isinstance(value, dict) or value.keys() - {f['id'] for f in fields}:
        _fail('workflow_record_fields_invalid', pointer, 'declared_input_fields_only', value)
    count = [0]
    def visit(item, depth, field_pointer):
        count[0] += 1
        if depth > 16 or count[0] > 8192:
            _fail('workflow_input_limit', field_pointer, 'bounded_json', item)
        if item is None or type(item) is bool:
            return
        if type(item) is str:
            if len(item.encode()) > 4000 or '\x00' in item:
                _fail('workflow_record_text_invalid', field_pointer, 'bounded_text_without_nul', item)
            return
        if type(item) in (int, float):
            if item != item or abs(item) > 2**53 - 1:
                _fail('workflow_input_number_invalid', field_pointer, 'finite_safe_number', item)
            return
        if isinstance(item, dict):
            if any(type(key) is not str or len(key.encode()) > 160 or '\x00' in key for key in item):
                _fail('workflow_input_json_invalid', field_pointer, 'bounded_json_keys', item)
            children = [(child, pointer + '/' + key if depth == 0 else field_pointer) for key, child in item.items()]
        elif isinstance(item, list):
            children = [(child, field_pointer) for child in item]
        else:
            _fail('workflow_input_json_invalid', field_pointer, 'json_value', item)
        for child, path in children:
            visit(child, depth + 1, path)
    visit(value, 0, pointer)
    if len(json.dumps(value, allow_nan=False).encode()) > 28000:
        _fail('workflow_input_limit', pointer, 'maximum_28000_bytes', value)


def validate_accepted_input(value, fields, pointer=''):
    if not isinstance(value, dict) or value.keys() - {f['id'] for f in fields}:
        _fail('workflow_record_fields_invalid', pointer, 'declared_fields_only', value)
    for field in fields:
        key, kind = field['id'], field['type']
        path = pointer + '/' + key
        if key not in value:
            if field['required']:
                raise WorkflowInputError('workflow_record_required_field', path, 'present', 'missing')
            continue
        item = value[key]
        if kind in ('string', 'date'):
            if (not isinstance(item, str) or len(item.encode()) > 4000 or '\x00' in item
                    or field['required'] and not item.strip()):
                _fail('workflow_record_text_invalid', path, 'nonblank_text' if field['required'] else 'text', item)
            if kind == 'date':
                try:
                    valid = len(item) == 10 and date.fromisoformat(item).isoformat() == item
                except ValueError:
                    valid = False
                if not valid:
                    _fail('workflow_record_date_invalid', path, 'canonical_calendar_date', item)
        elif kind == 'integer' and (type(item) is not int or abs(item) > 2**53 - 1):
            _fail('workflow_record_integer_invalid', path, 'safe_integer', item)
        elif kind == 'boolean' and type(item) is not bool:
            _fail('workflow_record_boolean_invalid', path, 'boolean', item)


def validate_environment(value, pointer=''):
    fields = [{'id': 'id', 'type': 'string', 'required': True},
              {'id': 'today', 'type': 'date', 'required': True},
              {'id': 'unix_milliseconds', 'type': 'integer', 'required': True}]
    validate_accepted_input(value, fields, pointer)
    if value['unix_milliseconds'] < 0 or value['unix_milliseconds'] > 253402300799000:
        _fail('workflow_example_environment_invalid', pointer + '/unix_milliseconds', 'supported_clock', value['unix_milliseconds'])
