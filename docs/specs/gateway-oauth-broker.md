# Spec: Gateway OAuth 2.1 Authorization Server & Broker (`gateway-oauth-broker`)

- **ADR:** [0006-gateway-oauth-broker](../decisions/0006-gateway-oauth-broker.md)
- **Status:** Draft (implementing)

## Observable Behavior

1. **Public MCP URL for Reverse Proxy (PosternProxy)**
   - `/idp` and `OIDCOptions` / `gateway.OIDCConfig` accept an optional `PublicMCPURL` (must be `https://...`, or loopback `http://` for tests, with no query or fragment).
   - When `PublicMCPURL` is set, `/.well-known/oauth-protected-resource` (`resource` and `authorization_servers`), `/.well-known/oauth-authorization-server` (`issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `jwks_uri`), and `401 WWW-Authenticate: Bearer resource_metadata="..."` all use `PublicMCPURL` regardless of `r.TLS`.

2. **Built-in OAuth 2.1 Discovery & JWKS (on the `8081` MCP listener)**
   - `GET /.well-known/oauth-protected-resource` returns RFC 9728 metadata pointing `authorization_servers` to the gateway's OAuth issuer when the OAuth broker is active.
   - `GET /.well-known/oauth-authorization-server` returns RFC 8414 metadata (`issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `jwks_uri`, `response_types_supported: ["code"]`, `grant_types_supported: ["authorization_code", "refresh_token"]`, `code_challenge_methods_supported: ["S256"]`, `scopes_supported: ["mcp:tools"]`, `token_endpoint_auth_methods_supported: ["none", "client_secret_post"]`).
   - `GET /.well-known/jwks.json` publishes the gateway's active ECDSA P-256 public key(s) (`alg: ES256`, `use: sig`). Private keys are never returned or logged.

3. **Dynamic Client Registration (`POST /oauth/register`, RFC 7591)**
   - Accepts `client_name`, `redirect_uris`, optional `token_endpoint_auth_method` (`none` or `client_secret_post`).
   - Rejects (`400`) empty `redirect_uris`, wildcards, fragments, custom schemes, or non-loopback `http://` URIs. Only `https://` or loopback `http://127.0.0.1` / `http://[::1]` / `http://localhost` are accepted.
   - Enforces a bounded number of registered clients to prevent unbounded storage growth.

4. **Authorization & Consent (`GET`/`POST /oauth/authorize`)**
   - Requires `response_type=code`, registered `client_id`, exact `redirect_uri` match, `code_challenge`, and `code_challenge_method=S256`. Invalid `client_id` or `redirect_uri` renders an error directly without redirecting (prevents open redirect).
   - Presents a login + consent form on the MCP listener:
     - **Local login:** authenticates against `management_users` password hash (rate-limited).
     - **External OIDC login (when `/idp` is active):** button initiates an upstream OIDC PKCE flow whose callback (`/oauth/oidc/callback`) authenticates the user and transitions to the consent screen. If the external OIDC `sub` matches an existing local password account, sign-in is refused to prevent subject collision.
   - Requires explicit user approval (`approve`) before issuing a short-lived single-use authorization code (`<= 5m`) bound to `client_id`, `redirect_uri`, `code_challenge`, `scope`, and `subject`.

5. **Token Endpoint (`POST /oauth/token`)**
   - `grant_type=authorization_code`: verifies `code` (single-use, unexpired), `client_id`, exact `redirect_uri`, and SHA-256 `code_verifier` matching `code_challenge`.
   - `grant_type=refresh_token`: verifies unexpired, unrevoked refresh token bound to `client_id`, rotates it (invalidating the previous refresh token), and issues a fresh access JWT.
   - Mints `ES256` JWTs with `iss`, `aud`, `sub`, `scope`, `iat`, `exp` (1 hour), `jti`.

6. **MCP Endpoint Verification (`internal/gateway`)**
   - Accepts JWTs signed by the gateway's built-in OAuth broker **and** (when configured) JWTs signed by the external OIDC provider.
   - Enforces `sub` != `""` and `!= "global"`, required scope (`mcp:tools`), and `storeSource.Lookup` / `resolveRoles` per-user server & tool authorization.

## Refusal & Security Tests

- Non-loopback/non-HTTPS `redirect_uri` in `/oauth/register` is rejected (`400`).
- `/oauth/authorize` without `code_challenge` or with `code_challenge_method=plain` is rejected.
- `/oauth/authorize` with mismatched `redirect_uri` does not redirect.
- `/oauth/token` with wrong `code_verifier`, replayed `code`, or mismatched `client_id` is rejected.
- Replayed rotated `refresh_token` is rejected.
- Local login with wrong password is rejected; UI session cookie on `8080` does not authenticate `/mcp/*`.
- External OIDC `sub` colliding with a local password user is rejected.
- Gateway-issued JWT without `mcp:tools` scope or for an ungranted server is rejected (`403`).
