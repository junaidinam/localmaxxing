"""Bounded, deterministic native layout observations, separate from design taste."""
import re

_SELECTOR = re.compile(r'(?:#[A-Za-z][A-Za-z0-9_.:-]*|\[data-omx(?:-[a-z0-9-]+)?="[A-Za-z0-9_.:-]+"\])\Z')
FIELDS = {'viewport', 'critical_selectors', 'horizontal_overflow', 'unlabeled_controls',
          'overlapping_controls', 'missing_critical_controls'}


def validate_layout_expected(value):
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise ValueError('layout_expected_invalid')
    viewport = value['viewport']
    if (not isinstance(viewport, dict) or set(viewport) != {'width', 'height'}
            or any(type(viewport[k]) is not int or not 320 <= viewport[k] <= 4096 for k in viewport)):
        raise ValueError('layout_viewport_invalid')
    selectors = value['critical_selectors']
    if (not isinstance(selectors, list) or not 1 <= len(selectors) <= 16
            or any(not isinstance(s, str) or len(s) > 128 or not _SELECTOR.fullmatch(s) for s in selectors)
            or len(set(selectors)) != len(selectors)):
        raise ValueError('layout_selectors_invalid')
    if (value['horizontal_overflow'] is not False
            or any(value[k] != [] for k in ('unlabeled_controls', 'overlapping_controls', 'missing_critical_controls'))):
        raise ValueError('layout_clean_observation_required')
    return value
