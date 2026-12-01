"""Closed data-only migration language, shared by package and Runtime validation."""
import json
import re


class RecordsMigrationError(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def validate_migration(value):
    def require(condition, reason):
        if not condition:
            raise RecordsMigrationError(reason)

    def fields(item, keys):
        require(isinstance(item, dict) and set(item) == set(keys), "records_fields_invalid")

    def name(item):
        require(isinstance(item, str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}", item)
                and item not in {"__proto__", "constructor", "prototype"}, "records_identifier_invalid")
        return item

    fields(value, {"schema_version", "from_version", "to_version", "operations"})
    require(type(value["schema_version"]) is int and value["schema_version"] == 1
            and type(value["from_version"]) is int and 1 <= value["from_version"] < 1_000_000
            and type(value["to_version"]) is int and value["to_version"] == value["from_version"] + 1,
            "records_migration_version_invalid")
    operations = value["operations"]
    require(isinstance(operations, list) and 1 <= len(operations) <= 64, "records_migration_operations_invalid")
    for op in operations:
        require(isinstance(op, dict), "records_migration_operation_invalid")
        if op.get("op") == "rename_collection":
            fields(op, {"op", "from", "to"})
            require(name(op["from"]) != name(op["to"]), "records_migration_noop")
        elif op.get("op") == "add_defaults":
            fields(op, {"op", "collection", "values"})
            name(op["collection"])
            require(isinstance(op["values"], dict) and 1 <= len(op["values"]) <= 64,
                    "records_migration_defaults_invalid")
            for key in op["values"]:
                name(key)
        else:
            raise RecordsMigrationError("records_migration_operation_invalid")
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
    except (ValueError, TypeError, RecursionError) as exc:
        raise RecordsMigrationError("records_json_invalid") from exc
    require(len(raw) <= 65_536, "records_migration_too_large")
    return value


def decode_migration(raw):
    if len(raw) > 65_536:
        raise RecordsMigrationError("records_migration_too_large")
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise RecordsMigrationError("records_json_invalid")
            value[key] = item
        return value
    try:
        value = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise RecordsMigrationError("records_json_invalid") from exc
    return validate_migration(value)


def validate_migration_chain(migrations, schema_version):
    if (type(schema_version) is not int or not 1 <= schema_version <= 65
            or len(migrations) != schema_version - 1):
        raise RecordsMigrationError("records_migration_chain_invalid")
    for expected, value in enumerate(migrations, 2):
        if validate_migration(value)["to_version"] != expected:
            raise RecordsMigrationError("records_migration_chain_invalid")

