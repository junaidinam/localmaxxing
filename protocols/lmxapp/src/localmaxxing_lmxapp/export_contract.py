"""Opt-in archive-bound CSV export; native selection grants the output path."""
import json
import re

CAPABILITY = 'csv-export-text-v1'
FILENAME = 'lmx-export-v1.json'
MAX_TEXT_BYTES = 1048576
CONTRACT = {'version': 1, 'capability': CAPABILITY, 'max_text_bytes': MAX_TEXT_BYTES,
            'authorization': 'native-save-panel', 'media_type': 'text/csv', 'read': False}


def render_export_contract():
    return json.dumps(CONTRACT, sort_keys=True, separators=(',', ':')) + '\n'


def parse_export_contract(value):
    if (not isinstance(value, dict) or value != CONTRACT or type(value.get('version')) is not int
            or type(value.get('max_text_bytes')) is not int or value.get('read') is not False):
        raise ValueError('export_contract_unsupported')
    return dict(CONTRACT)


def validate_download_expected(value):
    if (not isinstance(value, dict) or set(value) != {'filename', 'text'}
            or not isinstance(value['filename'], str)
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _.\-]{0,115}\.csv', value['filename'])
            or not isinstance(value['text'], str) or '\x00' in value['text']
            or len(value['text'].encode('utf-8')) > MAX_TEXT_BYTES):
        raise ValueError('export_expected_invalid')
    return value


def validate_write_request(value, *, session_id):
    if (not isinstance(value, dict) or set(value) != {'version', 'session', 'request_id', 'filename', 'mime_type', 'text'}
            or type(value['version']) is not int or value['version'] != 1
            or value['session'] != session_id or value['mime_type'] != 'text/csv'
            or not isinstance(value['request_id'], str)
            or not re.fullmatch(r'[1-9][0-9]{0,15}', value['request_id'])
            or int(value['request_id']) > 9_007_199_254_740_991):
        raise ValueError('export_request_invalid')
    validate_download_expected({'filename': value['filename'], 'text': value['text']})
    return value['filename'], value['text']
