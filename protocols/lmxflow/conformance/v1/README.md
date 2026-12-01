# LMXFlow v1 conformance corpus

`valid/` contains exact canonical bytes. A conforming reader accepts each file,
rebuilds the same bytes, and reports the SHA-256 of the complete file.

`invalid/` contains adversarial inputs with one intended primary failure:

| Fixture | Required error code |
|---|---|
| `duplicate-keys.lmxflow` | `duplicate_json_key` |
| `traversal-path.lmxflow` | `unsafe_relative_path` |
| `unknown-node.lmxflow` | `unknown_node_type` |

The automated document tests also synthesize BOM, comment, invalid UTF-8,
surrogate, NaN, Infinity, floating-point, noncanonical, excessive-depth, and
oversized cases without committing megabyte-scale fixtures.
