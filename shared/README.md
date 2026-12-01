# LocalMaxxing Shared Contracts

Authority-free Python contracts used by more than one LocalMaxxing product.
This is an internal family library, not an end-user product or control plane.

The package currently owns:

- confined deterministic atomic JSON state;
- the canonical selected-project layout and path-confinement contract; and
- generated-application cache, process, and persistent-data root helpers.

It must not acquire model routing, command execution, product UI, Runtime host
capabilities, signing, publication, licensing, or commercial policy.
