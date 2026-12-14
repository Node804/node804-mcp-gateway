# Evidence for decision 0002: the gateway reads the management store

[Decision 0002](../decisions/0002-gateway-reads-management-store.md) was
accepted on 2026-12-12. This record holds the evidence gathered since; the
decision text stays as accepted.

2026-12-12 — first implementation, uncommitted on `feature/gateway-connection`:

- One process, two loopback listeners: `cmd/gateway` serves the UI on
  `-listen` and MCP on `-mcp-listen` (default `127.0.0.1:8081`); non-loopback
  MCP addresses exit non-zero (`TestGatewayConnectionMCPListener`).
- One store, read at request time: `internal/management` gives the runtime a
  read-only `gateway.Source` that decodes the current record on every request
  and again before every call. The spike `credentials` table is not created in
  the management database (`TestGatewayConnectionChildProcessAuditAndErrors`).
  Grant removal, Disable and token revocation applied to the next call on an
  open client session (`TestGatewayConnectionLiveChangesApplyToExistingSession`).
- Explicit approval: a record stores the approved argument list and mode; any
  difference returns it to Ready to enable
  (`TestGatewayConnectionEnableStatesAndRefusals`).
- `./scripts/check.ps1` exit 0 on Windows with Go 1.27.5; the real Python
  HPE MSA server passed through the UI against a loopback simulator
  (`TestGatewayConnectionRealHPEMSAThroughUI`). Linux CI has not run this
  branch. Details and limits: [spec](../specs/gateway-connection.md#built-2026-12-12).

Subsequent authorized review corrections, uncommitted: the displayed installed
HPE MSA source can now reach explicit Enable; command/mode changes atomically
withdraw stored approval, including A → B → A across restart; upstream MCP
application errors return only a generic error. Independent red/green regressions,
fresh follow-up review, browser QA and the full Windows/real-Python check passed.
Exact evidence and limits: [review fixes](../specs/gateway-review-fixes.md).
