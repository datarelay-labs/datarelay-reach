# Linux deployment candidates (personal and central)

Both deployment modes share the existing native runtime and Rust execution
backend. Copy the appropriate example to an operator-managed regular JSON file,
and replace the fictional HTTPS MCP resource, registered client callback
templates and loopback port with approved configuration. Personal mode requires
one session; central mode allows up to 20 independent sessions (candidate bound,
not a production sizing recommendation). No credentials or native sessions
belong in this file.

Run the prerequisites check from the repository root:

```sh
node poc/cert-verify/deployment_preflight.mjs deploy/personal.example.json
node poc/cert-verify/deployment_preflight.mjs deploy/central.example.json
```

It validates bounded configuration, the existing fixed Rust binary and
point-in-time loopback port availability. It does not change another service,
configure ingress, authenticate, or install anything. Exit 0 means only those
prerequisites passed; exit 1 means an unavailable prerequisite; exit 2 means
invalid configuration. The port probe briefly binds loopback and releases it;
actual startup must still handle bind failure. Use a nonconflicting port and
coordinate ingress separately.

The trusted server assembly can call `openConfiguredNativeRuntime` with the
validated configuration and an actual trusted login controller. Missing or
unready controllers remain a hard startup failure. No default controller,
synthetic login fallback, public deployment, user client installation or
production approval is implied. Native product login and live client acceptance
remain outstanding.
