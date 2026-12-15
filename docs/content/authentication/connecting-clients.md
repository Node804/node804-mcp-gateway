---
title: "Connecting AI Clients"
description: "Connecting Claude, ChatGPT, Copilot, and local CLI/IDE clients to MCP Gateway."
weight: 20
---

## One Endpoint URL per Server

Each enabled MCP server is exposed as a stateless Streamable HTTP endpoint:

```text
http://127.0.0.1:8081/mcp/<server-id>
```

Or, behind **PosternProxy** with `PublicMCPURL` configured:

```text
https://<your-postern-host>/mcp/<server-id>
```

You add one connector per MCP server you want available in your AI client. All connectors share the same OAuth 2.1 login and enforce your `/my` selections, role permissions, and per-user credentials.

## Cloud Clients (Claude.ai, ChatGPT)

1. Expose `127.0.0.1:8081` behind **PosternProxy** over HTTPS (forwarding `/.well-known/*`, `/oauth/*`, and `/mcp/*`).
2. Set `MCP_GATEWAY_PUBLIC_MCP_URL=https://<your-postern-host>` (or in `/idp`).
3. Add `https://<your-postern-host>/mcp/<server-id>` as an MCP connector in Claude or ChatGPT. The client discovers `/.well-known/oauth-protected-resource`, registers via `/oauth/register`, and opens `/oauth/authorize` for login and consent.

## Local Clients (Claude Code, VS Code Copilot, Codex CLI)

Local clients on the same machine can connect directly to `http://127.0.0.1:8081/mcp/<server-id>` using either the OAuth 2.1 flow or (in `-dev-local-auth` mode) a short-lived `Authorization: Bearer <token>` issued from `/tokens`.
