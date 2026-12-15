# 0005. Authentication uses OIDC and MCP OAuth 2.0 by default, with opt-in local dev auth

- **Status:** Accepted on 2026-12-13 
- **Date:** 2026-12-13
- **Deciders:** Michael
- **Topics:** oidc, oauth2, authentication, tokens, key-custody, loopback

## Context

The management UI and MCP endpoint started with a local administrator password
and in-memory test tokens for loopback development, while production and
interoperable MCP clients require standard OIDC sign-in, OAuth 2.0 Protected
Resource Metadata (`RFC 9728`), and cryptographically verified JWT bearer tokens
with issuer, audience, scope, and expiry enforcement.

## Decision

1. Both UI (`127.0.0.1:8080`) and MCP (`127.0.0.1:8081`) listeners refuse
   non-loopback bind addresses at startup.
2. By default, `cmd/gateway` requires OIDC configuration at startup
   (`MCP_GATEWAY_OIDC_ISSUER`, `MCP_GATEWAY_OIDC_AUDIENCE`,
   `MCP_GATEWAY_OIDC_CLIENT_ID`, and `MCP_GATEWAY_OIDC_CLIENT_SECRET`); missing
   configuration fails startup closed unless `-dev-local-auth` is explicitly
   passed.
3. The MCP listener serves `GET /.well-known/oauth-protected-resource` with
   `resource`, `authorization_servers`, `scopes_supported`, and
   `bearer_methods_supported: ["header"]`. Missing or invalid bearer tokens
   receive `401` with `WWW-Authenticate: Bearer resource_metadata="..."`.
4. MCP bearer JWTs are verified via OIDC Discovery and JWKS (`github.com/coreos/go-oidc/v3`),
   enforcing asymmetric signature algorithms, `iss`, `aud`, `exp`/`nbf`,
   required scope (`MCP_GATEWAY_OIDC_SCOPE`, default `mcp:tools`, returning `403`
   `insufficient_scope` if absent), non-empty `sub` (refusing `"global"`), and
   roles from `MCP_GATEWAY_OIDC_ROLES_CLAIM` (default `roles`).
5. Management UI sign-in uses OIDC Authorization Code + PKCE (`S256`) with
   `state`, `nonce`, ID token verification, and required admin role
   (`MCP_GATEWAY_OIDC_ADMIN_ROLE`, default `mcp-admin`) before issuing the
   opaque `gateway_session` cookie. `/tokens` is disabled in OIDC mode.
6. Under `-dev-local-auth`, UI sign-in uses an operator-supplied administrator
   password and agent bearer tokens are short-lived (`<= 8h`), one-time-shown,
   SHA-256-hashed, in-memory-only local test tokens.
7. Local Windows development database key custody uses current-user DPAPI in
   `scripts/start-ui.ps1` (`storage/management-key.dpapi`), explicitly scoped
   to local development only.

## Consequences

All normal identity, token issuance, and key rotation live in the configured
OIDC provider, while local fixture runs without an IdP opt into `-dev-local-auth`.
Production deployment still requires live external IdP verification and external
key custody.

## Evidence

[0005-local-dev-auth-and-tokens](../evidence/0005-local-dev-auth-and-tokens.md)
