# Gateway serves servers from the management store

Status: Accepted on 2026-12-12 by Michael, in this chat: "Accept all defaults"
(proposed 2026-12-12 with the gateway connection spec).
Spec: [gateway connection](../specs/gateway-connection.md).

## Context

The management UI saves encrypted server records, per-owner configuration and
tool grants in its SQLite database. The gateway runtime from the spike takes a
fixed map of registrations at startup and reads configuration from its own
`credentials` table. Connecting them means choosing where the runtime gets its
data and how the two run.

## Decision

1. `cmd/gateway` runs both the management UI and the MCP endpoint in one
   process, on two separate loopback listeners (UI and MCP), so cookie/CSRF
   authentication and bearer authentication never share an origin.
2. The MCP runtime reads registrations, grants and configuration from the
   management store at request time, through a narrow read-only interface in
   `internal/gateway`. One database, one encryption key; no copy or sync.
3. A server is served only after an explicit administrator approval of its
   exact command. Saving is never approval.

## Alternatives considered

- **Separate gateway process reading the same database**: cleaner isolation,
  but two processes need the key and SQLite write coordination, with no
  benefit while everything is loopback-only.
- **Export/sync from the UI into the spike `credentials` table**: two copies of
  secrets that can drift; grant removals would lag.
- **One listener for UI and MCP**: simpler, but mixes cookie-authenticated
  pages and bearer-authenticated MCP on one origin.

## Consequences

Grant and disable changes apply on the next call. The `internal/gateway` API
changes from a fixed map to an interface; the spike keeps using an in-memory
implementation. Splitting the runtime into its own process later (for
deployment or isolation) means adding a read-only store connection, not
redesigning data. Revisit before any non-loopback listener or OIDC.
