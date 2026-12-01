"""Closed, optional exact-source scoped JavaScript consumer observations.

Counts are Runtime observations, never model assertions. The profile supports
exact exported module declarations and classic globals, including async
producers invoked inside synchronous consumers. Async consumers, generators
and unregistered lexical-only functions remain explicitly unsupported.
"""
import hashlib
import json
import re

PROFILE = 'scoped-call-v3'
PROFILES = {PROFILE, 'sync-call-v2'}
KERNEL_PROFILE = 'kernel-business-v1'
KERNEL_PROFILES = {KERNEL_PROFILE, 'kernel-business-v2'}
FEATURE_PROFILE = 'feature-actions-v1'
COMPONENT_PROFILE = 'feature-components-v1'
COMPONENT_FIELDS = {'component_kind', 'component_contract_sha256', 'action_symbol',
                    'action_source', 'action_member_sha256', 'action_attempt_id'}
FIELDS = {'attempt_id', 'candidate_sha256', 'contract_sha256', 'requirement_id',
          'producer_symbol', 'producer_source', 'consumer_symbol', 'consumer_source', 'id'}
MEMBERS = {'producer_member_sha256', 'consumer_member_sha256'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def validate_specs(value):
    if not isinstance(value, list) or len(value) > 8 or len(json.dumps(value).encode()) > 65536:
        raise ValueError('consumer_trace_specs_invalid')
    ids = set()
    if any(isinstance(row, dict) and row.get('profile') in {FEATURE_PROFILE, COMPONENT_PROFILE} for row in value) and (not all(
            isinstance(row, dict) and row.get('profile') in {FEATURE_PROFILE, COMPONENT_PROFILE} for row in value)
            or len({row.get('profile') for row in value}) != 1):
        raise ValueError('consumer_trace_mixed_profiles_invalid')
    if any(isinstance(row, dict) and row.get('profile') in KERNEL_PROFILES for row in value) and (not all(
            isinstance(row, dict) and row.get('profile') in KERNEL_PROFILES for row in value)
            or len({row.get('profile') for row in value}) != 1):
        raise ValueError('consumer_trace_mixed_profiles_invalid')
    for row in value:
        kernel = isinstance(row, dict) and row.get('profile') in KERNEL_PROFILES
        component = isinstance(row, dict) and row.get('profile') == COMPONENT_PROFILE
        feature = isinstance(row, dict) and row.get('profile') in {FEATURE_PROFILE, COMPONENT_PROFILE}
        allowed = ((FIELDS | MEMBERS | COMPONENT_FIELDS | {'profile', 'feature_id'},) if component else
                   (FIELDS | MEMBERS | {'profile', 'feature_id'},) if feature else
                   (FIELDS | MEMBERS | {'profile'},) if kernel else (FIELDS, FIELDS | MEMBERS))
        if not isinstance(row, dict) or set(row) not in allowed or not all(isinstance(v, str) for v in row.values()):
            raise ValueError('consumer_trace_spec_fields_invalid')
        if any(not re.fullmatch('[0-9a-f]{64}', row[k]) for k in ('id', 'candidate_sha256', 'contract_sha256')):
            raise ValueError('consumer_trace_digest_invalid')
        if any(not re.fullmatch('[0-9a-f]{64}', row[k]) for k in MEMBERS if k in row):
            raise ValueError('consumer_trace_member_digest_invalid')
        if row['id'] != digest({k: v for k, v in row.items() if k != 'id'}) or row['id'] in ids:
            raise ValueError('consumer_trace_identity_invalid')
        ids.add(row['id'])
        if kernel:
            from localmaxxing_lmxapp.workflow_source import validate_source
            try:
                validate_source(row['producer_source'], row['producer_symbol'])
            except (SyntaxError, ValueError) as exc:
                raise ValueError('consumer_trace_kernel_source_invalid') from exc
            if (row['consumer_symbol'] != 'handle_workflow'
                    or row['consumer_source'] != 'trusted-workflow-kernel-v' + ('2' if row['profile'] == 'kernel-business-v2' else '1') + ':' + row['consumer_member_sha256']):
                raise ValueError('consumer_trace_kernel_binding_invalid')
            continue
        if feature and (not re.fullmatch('[A-Za-z0-9_-]{1,96}', row['feature_id'])
                or row['consumer_symbol'] != 'invokeFeatureAction'):
            raise ValueError('consumer_trace_feature_binding_invalid')
        if component:
            if (row['component_kind'] not in {'action', 'helper'} or
                    any(not re.fullmatch('[0-9a-f]{64}', row[k]) for k in
                        ('action_member_sha256', 'component_contract_sha256')) or
                    not re.fullmatch('[A-Za-z_$][A-Za-z0-9_$]{0,95}', row['action_symbol']) or
                    not row['action_source'].startswith('async function ' + row['action_symbol'] + '(') or
                    not row['action_source'].endswith('}') or len(row['action_source'].encode()) > 16000 or
                    row['component_kind'] == 'helper' and row['producer_source'].startswith('async ') or
                    row['component_kind'] == 'action' and
                    (row['action_source'] != row['producer_source'] or row['action_symbol'] != row['producer_symbol'] or
                     row['action_member_sha256'] != row['producer_member_sha256'] or row['action_attempt_id'] != row['attempt_id'])):
                raise ValueError('consumer_trace_component_binding_invalid')
        for prefix in ('producer', 'consumer'):
            symbol, source = row[prefix + '_symbol'], row[prefix + '_source']
            if (not re.fullmatch('[A-Za-z_$][A-Za-z0-9_$]{0,95}', symbol)
                    or not (source.startswith('function ' + symbol + '(')
                            or (prefix == 'producer' or feature) and source.startswith('async function ' + symbol + '('))
                    or not source.endswith('}')
                    or len(source.encode()) > 16000):
                raise ValueError('consumer_trace_callable_invalid')
        if row['producer_symbol'] == row['consumer_symbol']:
            raise ValueError('consumer_trace_self_consumer_invalid')
    return value


def validate_observations(value, specs):
    validate_specs(list(specs))
    kernel = bool(specs) and all(row.get('profile') in KERNEL_PROFILES for row in specs)
    feature = bool(specs) and all(row.get('profile') in {FEATURE_PROFILE, COMPONENT_PROFILE} for row in specs)
    profiles = {specs[0]['profile']} if kernel or feature else PROFILES
    if not isinstance(value, dict) or set(value) != {'profile', 'rows'} or value['profile'] not in profiles:
        raise ValueError('consumer_trace_observation_invalid')
    rows = value['rows']
    if value['profile'] == 'sync-call-v2' and any(row['producer_source'].startswith('async ') for row in specs):
        raise ValueError('consumer_trace_legacy_async_unsupported')
    if not isinstance(rows, list) or len(rows) != len(specs):
        raise ValueError('consumer_trace_observation_count_invalid')
    for row, spec in zip(rows, specs):
        if (not isinstance(row, dict) or set(row) != {'id', 'status', 'completed_calls'}
                or row['id'] != spec['id'] or row['status'] not in {'installed', 'unsupported'}
                or type(row['completed_calls']) is not int or not 0 <= row['completed_calls'] <= 1000000
                or row['status'] == 'unsupported' and row['completed_calls'] != 0):
            raise ValueError('consumer_trace_observation_binding_invalid')
    return value
