"""Opt-in, archive-bound native plain-text copy contract.

The sidecar is a new capability contract; existing manifest serializations and
old package identities do not change. It lives beside the entry HTML and must
be present in the verified Runtime resource index.
"""
import json

CAPABILITY = "clipboard-write-text-v1"
FILENAME = "lmx-clipboard-v1.json"
MAX_TEXT_BYTES = 16384
CONTRACT = {"version": 1, "capability": CAPABILITY, "max_text_bytes": MAX_TEXT_BYTES,
            "authorization": "native-confirmation", "read": False}


def render_clipboard_contract():
    return json.dumps(CONTRACT, sort_keys=True, separators=(",", ":")) + "\n"


def parse_clipboard_contract(value):
    if (not isinstance(value, dict) or value != CONTRACT or type(value.get("version")) is not int
            or type(value.get("max_text_bytes")) is not int or value.get("read") is not False):
        raise ValueError("clipboard_contract_unsupported")
    return dict(CONTRACT)


def validate_write_request(value, *, session_id):
    if not isinstance(value, dict) or set(value) != {"version", "session", "request_id", "text"}:
        raise ValueError("clipboard_request_invalid")
    if type(value["version"]) is not int or value["version"] != 1 or value["session"] != session_id:
        raise ValueError("clipboard_session_invalid")
    import re
    if (not isinstance(value["request_id"], str) or not re.fullmatch(r"[1-9][0-9]{0,15}", value["request_id"])
            or int(value["request_id"]) > 9_007_199_254_740_991):
        raise ValueError("clipboard_request_invalid")
    if not isinstance(value["text"], str) or "\x00" in value["text"] or len(value["text"].encode()) > MAX_TEXT_BYTES:
        raise ValueError("clipboard_text_invalid")
    return value["text"]
