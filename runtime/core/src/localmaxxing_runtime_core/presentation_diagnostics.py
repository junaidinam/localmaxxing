"""Allowlisted geometry from a bound native receipt; never application data."""
import math
import re


def extract(mapping):
    result = {}
    def vector(value, length):
        return (isinstance(value, list) and len(value) == length and
                all(type(n) in (int, float) and math.isfinite(n) and abs(n) <= 10_000_000 for n in value))
    layout = mapping.get('layout_diagnostics')
    if isinstance(layout, dict):
        overflow, count, indexes = layout.get('horizontalOverflow'), layout.get('visibleControls'), layout.get('occludedControlIndexes')
        if (vector(layout.get('viewport'), 2) and type(overflow) in (int, float) and math.isfinite(overflow)
                and 0 <= overflow <= 10_000_000 and type(count) is int and 0 <= count <= 256
                and isinstance(indexes, list) and len(indexes) <= 256
                and all(type(i) is int and 0 <= i < 256 for i in indexes)
                and type(layout.get('truncated')) is bool):
            result['layout'] = {key: layout[key] for key in ('viewport', 'horizontalOverflow', 'visibleControls', 'occludedControlIndexes', 'truncated')}
    control = mapping.get('control_diagnostics')
    if isinstance(control, dict):
        if (vector(control.get('rectangle'), 4) and vector(control.get('viewport'), 2)
                and vector(control.get('scroll'), 2) and type(control.get('disabled')) is bool
                and isinstance(control.get('selectorSHA256'), str) and re.fullmatch('[a-f0-9]{64}', control['selectorSHA256'])
                and isinstance(control.get('occluderTag'), str) and re.fullmatch('[A-Za-z0-9-]{0,32}', control['occluderTag'])):
            result['control'] = {key: control[key] for key in ('rectangle', 'viewport', 'scroll', 'disabled', 'selectorSHA256', 'occluderTag')}
            if type(control.get('selectorMatches')) is int and 0 <= control['selectorMatches'] <= 10_000_000:
                result['control']['selectorMatches'] = control['selectorMatches']
            if type(control.get('documentReady')) is bool:
                result['control']['documentReady'] = control['documentReady']
    return result
