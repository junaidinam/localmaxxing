"""Closed host control records with a bounded metadata recovery corridor.

Model output, source captures and ordinary history cannot select this class.
Keep the writer and inventory classifier on the same exact path contract.
"""
from pathlib import PurePosixPath
import re

MAX_RECORD_BYTES = 128 * 1024
KEYS = frozenset({
    'loop/scheduler', 'loop/heartbeat', 'studio/controller', 'studio/capacity',
    'loop/resource-waits', 'loop/recovery-jobs', 'loop/recovery-actions',
    'loop/recovery-grants', 'loop/recovery-health', 'loop/deferred-control-events',
    'loop/provider-probe-failure', 'loop/supervisor-provider',
    'loop/local-supply-convergence', 'loop/candidate-review-service', 'loop/consumer-trace-service',
    'loop/local-service-demand', 'loop/delivery-budget', 'loop/delivery-takeover-turns',
    'loop/session-continuation', 'loop/useful-progress-watch',
    'loop/watchdog-state', 'loop/watchdog-intents', 'loop/watchdog-settlements',
    'loop/watchdog-admission',
    'loop/watchdog-guardian',
    'loop/local-supervisor-escalation',
    'loop/local-coding-start',
    'loop/recovery-region-cursor',
    'loop/health-recoveries',
    'studio/diagnostics', 'studio/controller-retry',
})


def is_control_path(relative):
    parts = PurePosixPath(str(relative)).parts
    if len(parts) < 6 or parts[:3] != ('runs', 'localmaxxing', 'supervised'):
        return False
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,95}', parts[3]) or parts[4] != 'control':
        return False
    key = '/'.join(parts[5:])
    return key.endswith('.json') and key[:-5] in KEYS
