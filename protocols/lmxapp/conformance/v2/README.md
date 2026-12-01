# LMXApp v2 Conformance Recipes

These recipes define portable valid and adversarial cases for independent
implementations. They test format and integrity only. They do not authorize
execution, establish publisher identity, or prove Runtime UX.

The executable reference cases are covered by
`protocols/lmxapp/tests/test_outcome_schema.py` and the trusted-builder tests.
Every v2 implementation must also run the unchanged v1 corpus.
