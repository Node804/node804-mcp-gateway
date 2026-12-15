# Self-service user portal

**Status:** Built (2026-12-14)  
**Governing ADRs:** [0002-gateway-reads-management-store](../decisions/0002-gateway-reads-management-store.md), [0005-local-dev-auth-and-tokens](../decisions/0005-local-dev-auth-and-tokens.md)

## Scope

Allows authenticated non-admin OIDC users to sign into the management UI,
view enabled MCP servers their roles permit, toggle which servers they want
active for their own account, copy their `/mcp/{server-id}` endpoint URLs, and
manage their own per-user upstream credentials without accessing administrator
pages, shared secrets, or other users' records.

## Observable acceptance criteria

1. **OIDC user sign-in & role separation:**
   - A non-admin OIDC user (valid ID token without `MCP_GATEWAY_OIDC_ADMIN_ROLE`,
     non-empty `sub != "global"`) succeeds at `GET /auth/callback` and is
     redirected (`303`) to `/my` with an opaque `gateway_session` cookie
     (`admin=false`, `subject=sub`, `roles=claim`).
   - Non-admin sessions are refused (`403`) on all administrator routes (`/`,
     `/servers`, `/servers/...`, `/idp`, `/activity`, `/tokens`).
2. **Server visibility & MCP URL:**
   - `GET /my` lists only `enabled` servers where at least one tool grants one
     of the user's roles, along with each server's `/mcp/{server-id}` URL.
   - Disabled, ungranted, or unconfigured-for-role servers do not appear.
3. **Per-user server selection:**
   - `POST /my/servers/{id}/select` stores the user's own selection (`enabled`
     or `disabled`) for `{id}` keyed by `session.subject` (ignoring any
     client-supplied owner field).
   - When a user disables `{id}` for their own account, `/mcp/{id}` refuses
     their bearer token identically to an unserved server, while other users'
     access to `{id}` is unaffected.
4. **Per-user credential self-service:**
   - On `per-user` servers visible to the user, `POST /my/servers/{id}/configuration`
     saves encrypted personal `Environment` / `Secrets` (or HPE MSA account
     fields) strictly under `session.subject`.
   - Shared values and global-mode configurations are never editable or
     readable by non-admin users, and saved secrets remain write-only/masked.
