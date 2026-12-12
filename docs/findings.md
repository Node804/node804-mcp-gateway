# Laravel Go spike findings — 2026-12-12

## Recommendation

Conditional go for the next evaluation increment. Laravel Go successfully hosted
the official MCP HTTP handler and supplied encryption without a Node.js backend,
React frontend or PHP runtime. No framework fork or compatibility shim was needed.
This was the initial spike recommendation. Michael subsequently accepted Laravel
Go and authorized the management UI; [ADR 0001](decisions/0001-use-laravel-go.md)
now governs the stack. Production deployment is not approved by either result.

## What the experiment establishes

| Question | Result | Evidence |
| --- | --- | --- |
| Can Laravel handle MCP traffic without interfering with protocol bodies? | Yes, for the tested Streamable HTTP exchanges | Real HTTP client through `routing.Router.Handle` and `web.Kernel` |
| Can role grants control discovery and direct invocation? | Yes, using the spike's explicit policy contract | Reader cannot discover/call admin tools or unknown tools; no child starts on refusal |
| Can users supply isolated stdio configuration? | Yes, with per-call child processes | Concurrent Alice/Bob calls return different key fingerprints, zones and PIDs |
| Can a server use shared configuration? | Yes | Both users receive the global configuration in global mode |
| Can missing user configuration safely refuse? | Yes | Carol's per-user call fails even with a global record present |
| Can framework encryption protect persisted credentials? | Yes, for tested record storage and integrity boundaries | Laravel AES-256-GCM, SQLite restart/roundtrip, plaintext absence, wrong-key/tamper/owner-swap tests |
| Can timeouts clean up the child? | Yes, for the cooperative fixture and tested timeout | Deadline test plus reaped `os/exec` process state |
| Can it build for Linux without cgo? | Yes | Linux amd64 cross-build including HPE MSA adapter, 29,432,725 bytes |
| Is identity-provider integration established? | No | Synthetic bearer issuer only; framework auth/OIDC not exercised |
| Is production runtime isolation established? | No | No Linux execution, containers, process-group supervision or malicious-child tests |
| Does a real NODE804 server work? | Yes, against a loopback simulator | Unmodified HPE MSA Python 0.1.0, local status and HTTPS login/show calls |
| Can fixed global fields coexist with personal secrets? | Yes, for the MSA profile | Shared endpoint/CA, separate mandatory usernames/passwords, forbidden overrides refused |

The gateway policy, token issuer, registration and credential-resolution code are
our code. This spike does not demonstrate Laravel's own authentication, policies,
ORM, migrations, queues or management UI. Database access uses `database/sql` and
the same pure-Go SQLite driver selected by the framework. The demonstrated
framework contributions are routing/HTTP adaptation and encryption.

## Costs and constraints observed

- Laravel Go v0.3.0 is a pre-1.0 dependency and requires Go 1.27 features. Our
  original machine-default Go 1.24.5 could not serve as the build toolchain.
- Importing full-stack routing brings a wider dependency graph than bare
  `net/http`. The demonstration has no Node build, but that does not establish
  the tooling requirements of a future full management UI.
- Initial vulnerability scanning found standard-library advisories in Go 1.27.0
  and a framework-selected `golang.org/x/net` issue. The final module requires
  Go 1.27.5 and overrides x/net to v0.64.0; its final scan passed. Dependency
  hygiene needs continuing attention regardless of framework selection.
- Running a versioned Go tool can select an older toolchain than the module.
  The scanner initially could not parse Go 1.27 code. The check explicitly sets
  `GOTOOLCHAIN=go1.27.5`, which resolved it.
- One process per call avoids cross-user state reuse but pays startup cost.
  No representative latency, throughput or warm-pool performance was measured.
- A nonzero active-process metric after a response is treated as a cleanup
  failure. No descendant-process containment guarantee follows from this.
- Race instrumentation was unavailable because this Windows environment has
  no cgo/C compiler setup. Concurrency assertions passed without instrumentation.

## Next bounded evaluation

The representative HPE MSA integration and fixed/user field-policy tests now
pass with synthetic credentials against a loopback HTTPS simulator; see
[the integration record](hpe-msa-spike.md). Next exercise real OIDC/MCP-client
authentication and run the suite with race detection on Linux. Representative
workload performance, credential rotation and broader upstream error cases remain
unverified.
Only after those checks should a person accept the stack decision and begin the
production Agent804 harness and management interface.

## Reproduce

From the repository root:

```powershell
./scripts/check.ps1
go run ./cmd/spike
```

Linux: `sh scripts/check.sh` then `go run ./cmd/spike`. The Linux script is
provided but has not been executed in this Windows session.

Upstream references:

- [Laravel Go framework](https://github.com/laravel/go-framework/tree/v0.3.0)
- [Laravel Go installation and beta status](https://laravel.com/go/docs/installation)
- [Laravel Go routing](https://laravel.com/go/docs/routing)
- [Laravel Go encryption](https://laravel.com/go/docs/encryption)
- [Official MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk/tree/v1.9.1)

No commit, push, deployment or production credential was used.
