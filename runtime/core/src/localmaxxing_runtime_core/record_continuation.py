"""Closed native-plan record-snapshot continuation marker; no path authority."""
import re

FIELDS = frozenset({'version', 'mode', 'source_artifact_sha256', 'source_plan_sha256',
    'source_use_record_sha256', 'storage_root_sha256', 'effective_app_identity',
    'record_schema_sha256', 'snapshot_sha256'})


def validate(value, *, phases, persistence):
    if (not isinstance(value, dict) or set(value) != FIELDS or type(value.get('version')) is not int
            or value['version'] != 1 or value.get('mode') not in {'retired_record_snapshot', 'retired_static_record_snapshot'}
            or not re.fullmatch(('static-app-' if value.get('mode') == 'retired_static_record_snapshot' else 'runtime-app-')
                                + r'[0-9a-f]{64}', str(value.get('effective_app_identity', '')))
            or any(not re.fullmatch('[0-9a-f]{64}', str(value.get(k, '')))
                   for k in FIELDS if k.endswith('_sha256'))
            or persistence != 'preserve' or not isinstance(phases, list) or len(phases) != 2
            or any(p.get('initial_data') or p.get('fixtures') for p in phases)):
        raise ValueError('native_record_continuation_invalid')
    first = next((p for p in phases if p.get('phase') == 'first'), {})
    steps = first.get('actions', []) + first.get('observations', [])
    # Host checks the expected value against the exact retired record snapshot;
    # the Runtime must observe it before a successor can mutate any records.
    observed = False
    for step in steps:
        if step.get('kind') == 'assert_storage':
            observed = True
            break
        if step.get('kind') not in {'open', 'resize'}:
            break
    if not observed:
        raise ValueError('native_continuation_initial_storage_assertion_required')
    return dict(value)
