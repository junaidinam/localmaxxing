# LocalMaxxing Runtime

Runtime is the free application that opens `.lmxapp` documents.
On macOS, install Runtime once so Launch Services claims `.lmxapp`. On Windows,
unzipping alone does not associate the extension: run `Register-lmxapp.cmd`,
use File → Associate / Repair, or `--repair-document-handler` after extracting
to a stable folder (for example `%LOCALAPPDATA%\LocalMaxxing\`). Supported
generated offline utilities then work without Studio, Ollama or Frontier
credentials. Public release and clean-machine Finder/use/reopen proof remain
unqualified. Runtime-only delivery is an explicit packaging mode.

- `app/windows/`: WinForms/WebView2 host, current-user `.lmxapp` association,
  and document-handler status/repair CLI.

Keep app documents and Runtime-managed records when updating/uninstalling the
application. Browser-local data may be bound to an artifact version; important
business records need stable Runtime-managed identity and explicit migration.
Native Python records live in Runtime's macOS Application Support directory
under `LocalMaxxing Runtime/ApplicationData`; sandboxed installs use the
container's directory. Project compatibility runs use
`<project>/data/generated-apps`. Export important records before an upgrade;
bundle rollback does not reverse data migrations. Uninstall should preserve
documents and records. The macOS host targets macOS 13 or later.

- `app/macos/`: native macOS application and Finder document association.
- `core/`: minimal trust and update policy implementation.
- `schemas/`: Runtime-owned update contracts.

Runtime may depend on the public LMXApp protocol. It must not import Atlas,
Studio, planners, model providers, task graphs, or package-building authority.

## Historical viewer implementation

These retained passive profiles are implementation history. The current product
envelope is generated offline HTML/CSS/JavaScript utilities with optional Python
standard library/SQLite, delivered solely as `.lmxapp`.

- Passive v2 profiles use one native AppKit shell with a capability-gated
  toolbar, menu commands, optional contextual sidebar, content area, and a
  hidden-by-default inspector.
- Reader, document, research, data, media, collection, and safe artifact
  profiles advertise only commands they implement.
- Generated software bypasses the passive shell and keeps its verified
  zero-chrome product window.
- Window/sidebar preferences are Runtime-owned. Reading anchors and bookmarks
  are additionally bound to the artifact digest. Neither changes `.lmxapp`
  bytes.
- Failures show a short user action first; sanitized technical detail is
  expandable.

The v1.0.1 Mac disk image is signed and notarized. Quick Look, Finder behavior
on clean installations, and assistive technology require separate testing.
