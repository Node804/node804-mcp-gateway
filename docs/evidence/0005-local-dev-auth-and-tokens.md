# Evidence: ADR 0005 Authentication uses OIDC and MCP OAuth 2.0 by default, with opt-in local dev auth

- **ADR:** [0005-local-dev-auth-and-tokens](../decisions/0005-local-dev-auth-and-tokens.md)

## 2026-12-13: Loopback, session, token expiry, and revocation tests (`-dev-local-auth`)

- **Spec and criteria:** [gateway-connection](../specs/gateway-connection.md), [management-ui](../specs/management-ui.md)
- **Revision:** `fc0b7d4` on `feature/gateway-connection`
- **Tests:**
  - `cmd/gateway/main_acceptance_test.go`: `TestGatewayConnectionMCPListener`
  - `internal/management/app_test.go`: `TestExpiredAdministratorSessionCannotReadManagementData`, `TestRepeatedLoginFailuresAreLimited`, `TestManagementAuthenticationAndWriteBoundaries`
  - `internal/management/gateway_connection_acceptance_test.go`: `TestGatewayConnectionTokensIssueListRevokeAndRestart`, `TestGatewayConnectionMCPAuthenticationRefusals`, `TestGatewayConnectionExpiredTokenIsRefused`
- **Command and result:** `./scripts/check.ps1` exited `0` (all tests above passed, including 62.40s real token expiry).
- **Confirmed:** Non-loopback bind addresses refused; login rate limiting, CSRF, and session expiry enforced; bearer tokens refused after restart, revocation, or expiry; UI cookies rejected on MCP listener.
- **Contradicted:** none observed
- **Learned:** In-memory tokens keep test/dev restarts clean without token-revocation DB migrations.
- **Not tested or built:** OIDC/OAuth discovery, audience/scope validation, and production KMS/key rotation.

## 2026-12-13: Loopback OIDC/JWKS provider and PKCE acceptance verification

- **Spec and criteria:** [oidc-and-mcp-oauth](../specs/oidc-and-mcp-oauth.md)
- **Revision:** uncommitted working tree on top of `fc0b7d4` (`feature/gateway-connection`)
- **Tests:**
  - `internal/gateway/oidc_test.go`: `TestOIDCProtectedResourceMetadataAndBearerValidation`
  - `internal/management/oidc_acceptance_test.go`: `TestOIDCManagementLoginPKCEAndRefusals`, `TestGatewayRefusesStartupWithoutOIDCUnlessDevLocalAuth`, `TestIDPSetupUIEncryptedPersistenceAndLiveActivation`
- **Command and result:** `./scripts/check.ps1` exited `0`.
- **Confirmed:** RFC 9728 `/.well-known/oauth-protected-resource` metadata, `401` `resource_metadata` challenge, `403` `insufficient_scope`, JWT `iss`/`aud`/`exp`/`sub` validation, JWKS `kid` rotation, UI OIDC Authorization Code + PKCE (`S256`) login, `state`/`nonce`/admin-role refusals, `/tokens` `404` in OIDC mode, startup refusal without OIDC unless `-dev-local-auth` is set, and `/idp` encrypted persistence, write-only `client_secret`, non-HTTPS refusal, and live OIDC activation.
- **Contradicted:** none observed
- **Learned:** `gateway_oidc` state cookie requires `SameSite=Lax` for the IdP redirect back to `/auth/callback`, while `gateway_session` remains `SameSite=Strict`.
- **Not tested or built:** Live external OIDC IdP (e.g., Entra ID, Okta, Keycloak) and dynamic client registration.
- **Owner follow-up:** Verify against a real external OIDC issuer before production.
