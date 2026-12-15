---
title: "OIDC & Built-in OAuth 2.1 Broker"
description: "Supporting both local users and external OIDC identities over OAuth 2.1."
weight: 10
---

## Built-in OAuth 2.1 Authorization Server

MCP Gateway exposes a built-in OAuth 2.1 Authorization Server on the MCP listener (`127.0.0.1:8081`) so both **local gateway users** and **external OIDC users** can authenticate from cloud and local MCP clients:

* `GET /.well-known/oauth-protected-resource` (RFC 9728)
* `GET /.well-known/oauth-authorization-server` (RFC 8414)
* `GET /.well-known/jwks.json` (ECDSA P-256 public key; private key encrypted in SQLite)
* `POST /oauth/register` (RFC 7591 Dynamic Client Registration for `https://` and loopback `http://` redirect URIs)
* `GET`/`POST /oauth/authorize` (requires PKCE `S256` and explicit user consent)
* `POST /oauth/token` (issues 1-hour `ES256` JWTs and rotating single-use refresh tokens)

## Simultaneous Local + External OIDC Users

When an external IdP is configured and activated on **Identity provider** (`/idp`), `/oauth/authorize` offers both:

* **Local username & password** sign-in (verified against `management_users`).
* **Sign in with External OIDC** (delegates to the external IdP and returns via `/oauth/oidc/callback`).

To prevent impersonation, an external OIDC `sub` that matches an existing local password account is refused (`403`).

<figure>
  <img src="/images/idp.png" alt="Identity provider and Public MCP URL configuration">
  <figcaption>Configuring External OIDC and the Public MCP URL for PosternProxy.</figcaption>
</figure>
