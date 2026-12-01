# LocalMaxxing Runtime Core

Independent Python core for the free LocalMaxxing Runtime application. It
owns `.lmxapp` activation, sealed content caching, archive dispatch/opening,
the constrained Python child lifecycle, authenticated loopback gateway,
Runtime-owned data, typed capabilities, diagnostics, lifecycle policy, trust,
updates, and the Runtime CLI. `.lmxflow` prototypes are historical evidence and
are not a Runtime product surface.

Native launch-proof validation is Runtime-owned. The exact schema binds the
artifact digest and activation identity, requires a ready outcome and at least
one generated window, and rejects Studio/controller startup, child processes,
symlinks, stale identities, and caller-authored extra fields.

Product Ready use proof also verifies the signed host/core App Sandbox profile,
drives two distinct native sessions, and forwards only digest-bound private
fixture stages selected by Studio. Runtime revalidates each fixture before the
Swift host exposes it to the declared file input; fixture content and original
user filenames are excluded from evidence records. The host's narrowly scoped
WebKit client entitlement exists so WKWebView can launch its NetworkProcess;
custom-scheme transport, navigation policy, CSP, page-world guards, and proof
validation keep generated application content offline.

For an explicitly requested native QA run, `localmaxxing-runtime prove-use`
exposes that same open/use/close/reopen engine. The caller must supply the exact
package, use-plan, acceptance and Runtime-build SHA-256 identities, the selected
native host, and a fresh proof directory. Its JSON output retains both native
proof paths and their digests. Optional phase-specific fixture paths are still
validated against the frozen use plan. It never bypasses Python activation or
creates a passing persistence result from launch success alone.

`localmaxxing-runtime runtime-dependency-identity --json` reports this process's
loaded Python/SQLite identity through the shared receipt contract. It opens only
an in-memory database and does not load Studio or Atlas. Schema-2 macOS product
manifests probe the embedded Runtime and Studio cores independently; the loaded
dependency minimum-fix policy is separate from native release qualification.

Dependencies are deliberately narrow: the public LMXApp SDK, authority-free
LocalMaxxing shared contracts, `filelock`, `psutil`, and the Python standard
library. This package imports neither Atlas nor Studio. It cannot plan, build,
sign, publish, route models, or declare an application complete.
