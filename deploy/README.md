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

## Running transport health and shutdown

After an authorized operator starts the configured native runtime, run:

```sh
node poc/cert-verify/deployment_health_cli.mjs /path/to/operator-config.json
```

The probe makes three bounded, anonymous requests to the configured loopback
port: protected-resource metadata, issuer metadata and anonymous MCP denial.
It checks the exact expected HTTPS resource/issuer and OAuth routes, not merely
TCP connectivity. Exit 0 means transport contract PASS; exit 1 means transport
not qualified; exit 2 means invalid configuration. It never follows redirects,
sends credentials, emits upstream bodies, or claims authenticated DP readiness.

The trusted in-process runtime handle also provides `health()` with
RUNNING/STOPPING/STOPPED/STOP_INCOMPLETE/STOP_FAILED lifecycle state. Shutdown is idempotent.
STOPPED requires the listener to close, transport and native reservations to be
cleared, and the trusted controller to acknowledge cleanup. Incomplete cleanup
returns an explicit failure; only aggregate counts are exposed to the operator.
This is not proof of remote DP logout. No new public health route
or user tool is installed.
