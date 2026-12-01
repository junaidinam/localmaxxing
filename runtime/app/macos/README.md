# LocalMaxxing Runtime For macOS

Canonical native Runtime source, resources, and tests live in this independent
Swift package. Runtime owns `.lmxapp` document activation and has no Atlas or
Studio control authority. Retained workflow prototype files are excluded from
the shipped Swift targets.

The shipped host and embedded Runtime Core use exact App Sandbox entitlement
profiles. The trusted host has the outbound-client entitlement required for
WKWebView to start its separate NetworkProcess; generated `.lmxapp` content
does not receive a network surface. It is confined to the `app-resource`
scheme, exact packaged navigation, `connect-src 'none'`, document-start API
guards, and a zero-network-violation proof requirement. Native Product Ready
probes bind the package, Runtime build and sandbox profile, controller plan,
visible actions, observed outputs, persistence challenge, close/reopen process
identities, and any digest-verified controller-brokered input fixture.

Self-closing launch/use probes run in the background: Launch Services does not
activate Runtime, and Runtime retains sized native windows and WebKit views
without displaying them or taking focus. Proof generation, record persistence,
and close/reopen checks still execute normally. Ordinary document opens remain
visible. For visible launch debugging, request a launch proof without
`--localmaxxing-generated-app-close-after-ready`.
