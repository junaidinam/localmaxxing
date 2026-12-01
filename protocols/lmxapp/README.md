# LMXApp

LMXApp is the public, versioned portable-outcome protocol used by
LocalMaxxing Runtime and compatible tools. This canonical package contains the
normative version 1 generated-application and version 2 portable-outcome
schemas, stable errors, pure bounded Python inspector, golden-document
compatibility tests, and valid/adversarial conformance recipes.

The separate `generated-app-v3` schemas describe signed static applications with
Runtime-owned records: source manifest 3, launch plan 9 and package identity 2.
They preserve existing Python V2 schemas and receipts. JSON migration validation
is pure and bounded; actual publisher adoption, signature verification, storage
and application use belong to Runtime. See the [generated-app-v3 schemas](schemas/lmxapp/generated-app-v3).

The exact `.lmxapp` extension and archive comment
`LocalMaxxing generated app v1` are frozen v1 compatibility bytes. V2 uses the
exact comment `LMXApp portable outcome v2`. These comments are neither
publisher identity, trust, nor capability grants.

```bash
lmxapp inspect Example.lmxapp --json
lmxapp validate Example.lmxapp --json
```

Validation establishes package integrity and format conformance. It does not
establish publisher identity, grant capabilities, authorize Python execution,
build packages, or host applications. The proprietary builder and native
Runtime host remain outside this package.
