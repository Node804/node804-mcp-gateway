# 0006. Built-in OAuth 2.1 Authorization Server and Broker behind Reverse Proxy

- **Status:** Accepted on 2026-12-15
- **Date:** 2026-12-15
- **Deciders:** Michael
- **Amends:** [0005. Authentication uses OIDC and MCP OAuth 2.0 by default, with opt-in local dev auth](0005-local-dev-auth-and-tokens.md)
- **Topics:** oauth2, oidc, pkce, dcr, reverse-proxy, local-users

## Context

[ADR 0005](0005-local-dev-auth-and-tokens.md) assumed all MCP OAuth 2.0 clients
authenticate directly against an external OIDC provider while the gateway acts
purely as a Resource Server, and bound both listeners to `127.0.0.1` over plain
HTTP. To support both **local gateway users** (username/password) and
**external OIDC users** connecting from cloud/web MCP clients (ChatGPT, Claude,
Copilot) through a TLS-terminating reverse proxy (PosternProxy), cloud clients
require a single OAuth 2.1 Authorization Server with `https://` discovery
metadata, Dynamic Client Registration (RFC 7591), and PKCE (`S256`).

## Decision

1. **Loopback binding preserved; public `https://` URL configurable.** Both
   listeners (`127.0.0.1:8080` UI and `127.0.0.1:8081` MCP) remain strictly
   loopback-bound. An optional `PublicMCPURL` (`MCP_GATEWAY_PUBLIC_MCP_URL` or
   `/idp` configuration) specifies the external `https://` origin served by
   PosternProxy so RFC 9728, RFC 8414, and `WWW-Authenticate` advertise the
   public HTTPS URLs without trusting arbitrary `Host` or `X-Forwarded-Proto`
   headers.
2. **Built-in OAuth 2.1 Authorization Server / Broker on the MCP listener.**
   The MCP listener (`8081`) serves:
   - `GET /.well-known/oauth-protected-resource` (RFC 9728)
   - `GET /.well-known/oauth-authorization-server` (RFC 8414)
   - `GET /.well-known/jwks.json`
   - `POST /oauth/register` (RFC 7591 Dynamic Client Registration, restricted to
     exact `https://` or loopback `http://` redirect URIs)
   - `GET`/`POST /oauth/authorize` (requires PKCE `S256`, registered client +
     exact `redirect_uri`, and explicit user consent)
   - `POST /oauth/token` (authorization code + PKCE verification and rotating
     refresh tokens, minting short-lived `ES256` JWTs)
3. **Simultaneous Local + External OIDC users.** On `/oauth/authorize`, users can
   sign in with their local gateway username/password, or (when an external IdP
   is configured in `/idp`) delegate sign-in to the external IdP and return via
   `/oauth/oidc/callback` on the MCP listener. The gateway issues the MCP
   access JWT in both cases, while `internal/gateway` continues to accept
   direct external-IdP JWTs when OIDC is enabled.
4. **Subject collision guard.** A local account with a password cannot be
   impersonated by an external OIDC `sub`, and `"global"` is always rejected.
5. **Signing key custody.** The gateway generates an ECDSA P-256 signing keypair
   encrypted at rest in SQLite using the management key (`repository.cipher`).
   This remains local/single-node custody; production HSM/KMS custody remains
   open work in [docs/security.md](../security.md).
6. **External OIDC is optional at startup.** Because the gateway now provides its
   own OAuth 2.1 Authorization Server and local Gateway Admin accounts, startup
   succeeds without `-dev-local-auth` whenever external OIDC, a persisted
   Gateway Admin user, or a 16–72 byte `MCP_GATEWAY_ADMIN_PASSWORD` is configured,
   failing closed only when none of those exist.

## Consequences

Cloud and local MCP clients can authenticate both local gateway users and
external OIDC users through a single OAuth 2.1 flow behind PosternProxy,
without exposing the admin Management UI (`127.0.0.1:8080`) externally.

## Spec

[gateway-oauth-broker](../specs/gateway-oauth-broker.md)
