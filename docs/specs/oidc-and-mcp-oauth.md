# OIDC and MCP OAuth interoperability

**Status:** Built (criteria verified against loopback test IdP on 2026-12-13)  
**Governing ADR:** [0005-local-dev-auth-and-tokens](../decisions/0005-local-dev-auth-and-tokens.md)

## Scope

Replaces local password login and in-memory test tokens with OIDC
Authorization Code + PKCE for the management UI and OAuth 2.0 / OIDC JWT
validation + Protected Resource Metadata on the MCP listener. Loopback-only
binding and per-server/per-tool authorization remain unchanged.

## Startup configuration

- `MCP_GATEWAY_OIDC_ISSUER`: HTTPS (or loopback HTTP for tests) OIDC issuer URL.
- `MCP_GATEWAY_OIDC_AUDIENCE`: expected `aud` claim for MCP bearer tokens.
- `MCP_GATEWAY_OIDC_CLIENT_ID` / `MCP_GATEWAY_OIDC_CLIENT_SECRET`: UI client credentials.
- `MCP_GATEWAY_OIDC_ADMIN_ROLE`: role required for management UI access (default `mcp-admin`).
- `MCP_GATEWAY_OIDC_ROLES_CLAIM`: JWT claim carrying roles (default `roles`).
- `MCP_GATEWAY_OIDC_SCOPE`: required OAuth scope for MCP calls (default `mcp:tools`).
- `-dev-local-auth`: explicit opt-in flag retaining local password + `/tokens` for local fixtures.

## Observable acceptance criteria

### MCP OAuth resource server
1. `GET /.well-known/oauth-protected-resource` on the MCP listener returns `200`
   JSON containing `resource`, `authorization_servers` (the configured issuer),
   `scopes_supported`, and `bearer_methods_supported: ["header"]`.
2. Missing, malformed, expired, wrong-issuer, wrong-audience, `alg=none`, or
   unknown-signature bearer tokens on `/mcp/{id}` return `401 Unauthorized` with
   `WWW-Authenticate: Bearer resource_metadata="..."`.
3. A valid JWT missing the required scope returns `403 Forbidden` with
   `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`.
4. A valid JWT with `sub` = `""` or `"global"` (case-insensitive) is refused (`401`).
5. A valid JWT with required scope and `roles` maps `sub` to `Principal.Subject`
   and `roles` to `Principal.Roles` for tool discovery, calls, and per-user credentials.
6. JWKS key rotation (`kid` miss triggering a JWKS refresh) succeeds seamlessly.

### Management UI OIDC sign-in
7. `GET /login` in OIDC mode redirects to the provider's authorization endpoint
   with `response_type=code`, `code_challenge_method=S256`, `state`, and `nonce`.
8. `GET /auth/callback` exchanges the code, validates ID token `iss`, `aud`,
   `nonce`, `exp`, and sets the opaque `gateway_session` cookie: users with the
   admin role land on `/` (`admin=true`), while non-admin OIDC users land on
   `/my` (`admin=false`) and are refused (`403`) on admin routes.
9. Mismatched `state` or mismatched `nonce` is refused (`401`) and sets no
   session cookie.
10. `/tokens` returns `404` in OIDC mode; `-dev-local-auth` preserves local password
    and `/tokens` when explicitly enabled.
11. `cmd/gateway` refuses to start when OIDC env vars (and any saved IdP in the
    database) are missing and `-dev-local-auth` is false.

### Identity provider setup UI (`/idp`)
12. `GET /idp` renders the Identity provider form. When startup `MCP_GATEWAY_OIDC_*`
    env vars are set, the form is read-only and `POST /idp` is refused (`403`).
13. `POST /idp` validates inputs (HTTPS or loopback HTTP issuer only) and saves
    encrypted configuration in `management.sqlite` without fetching the issuer URL.
    `client_secret` is write-only, masked on read, and preserved when submitted blank.
14. `POST /idp/activate` runs OIDC discovery (`/.well-known/openid-configuration`);
    invalid/unreachable issuers fail with `422` without breaking the current mode,
    while a valid issuer switches the UI and MCP listener live to OIDC mode.
15. Restarting `management.New` without env vars loads the saved IdP from
    `management.sqlite` and starts in OIDC mode.
