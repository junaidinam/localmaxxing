# LMXFlow

LMXFlow v1 is LocalMaxxing's bounded, data-only format for manually triggered
workflows over a user-selected local folder. It is separate from the frozen
`.lmxapp` format.

An `.lmxflow` contains declarative inputs, typed node ports, finite graph and
model budgets, root-relative file patterns, verification contracts, and build
provenance. It contains no executable payload. V1 has no shell, arbitrary-code,
HTML, plugin, watcher, schedule, or network node.

The Python validator is authoritative for semantic graph, type, capability,
and path checks. `schemas/v1/lmxflow.schema.json` supplies the portable shape
contract. Both fail closed on unknown document fields, node types, and
capabilities.

The published document uses the LocalMaxxing canonical JSON profile: UTF-8,
NFC strings, sorted object keys, two-space indentation, one trailing newline,
no BOM, duplicate keys, comments, non-finite numbers, or floating-point
numbers. Decimal domain values must be represented as explicitly typed strings
in a later node contract. The document ceiling is 1 MiB and nesting is bounded.

Commands:

```bash
lmxflow build workflow/workflow.yaml outputs/MyWorkflow.lmxflow
lmxflow validate outputs/MyWorkflow.lmxflow
lmxflow inspect outputs/MyWorkflow.lmxflow
```

`inspect` reports identity, counts, capabilities, and whole-file SHA-256. It
does not print prompts, examples, or embedded content.
