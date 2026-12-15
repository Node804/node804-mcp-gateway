---
title: "MCP Gateway User Manual"
description: "On-premises management, OAuth 2.1 authentication, and isolated stdio execution for Model Context Protocol (MCP) servers."
---

**MCP Gateway** is NODE804's on-premises gateway for stdio MCP servers. It acts as the control plane between your AI clients (Claude, ChatGPT, Copilot, Codex, IDE agents) and your infrastructure MCP servers:

* **Curated Server Registry & One-Click Install:** Register servers from the [NODE804 Server Registry](https://github.com/Node804/node804-mcp-registry) (with GitHub Releases sync) or bring any `uvx`, `pip`, `npx`, Docker/OCI, Git, or local executable.
* **Encrypted Configuration & `GatewayKeyring`:** Store shared and per-user settings, write-only secrets, structured JSON/YAML config files, and Python `keyring` credentials encrypted at rest in SQLite.
* **Role-Based Access Control:** Separate **Gateway Admins**, **MCP Server Admins**, and **Regular Users**, with per-server and per-tool role grants.
* **OAuth 2.1 Broker & External OIDC:** Authenticate both local gateway accounts and external OIDC identities over RFC 9728 / RFC 8414 / RFC 7591 DCR + PKCE (`S256`), ready to sit behind a TLS reverse proxy such as PosternProxy.

<figure>
  <img src="/images/overview.png" alt="MCP Gateway Overview dashboard">
  <figcaption>MCP Gateway Management UI Overview showing registered servers, configuration status, and recent activity.</figcaption>
</figure>
