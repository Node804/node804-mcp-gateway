# Use Laravel Go for MCP Gateway

Status: Accepted on 2026-12-12 by Michael, in this chat:
“ok let's move forward with Laravel Go and start building the management UI”.

## Context

The foundation and real NODE804 HPE MSA integration passed with synthetic data.
The existing ecosystem uses Python and Go. Configuration, access control and
local operation matter more than adopting another backend language.

## Decision

1. Build the gateway and management application in Go using Laravel Go.
2. Retain the official Go MCP SDK for transport interoperability.
3. Start the management UI with server-rendered HTML; no React or Node build is
   required for this increment. This UI detail can evolve independently.
4. Keep the spike as regression evidence, not proof of production readiness.

## Consequences

Pin framework/toolchain versions, retain refusal tests and dependency scans,
and verify OIDC, Linux runtime isolation and real deployment separately.

Evidence: [0001](../evidence/0001-laravel-go.md).
