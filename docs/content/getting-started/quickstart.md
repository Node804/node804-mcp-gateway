---
title: "Quickstart: Your First MCP Server"
description: "Register, install, configure, enable, test, and grant access to your first MCP server."
weight: 20
---

Once the gateway is running, open `http://127.0.0.1:8080` and sign in as the administrator.

## 1. Register a server

Click **+ Register server** and choose a server from the **NODE804 Server Registry** (for example `Network Switches` / `node804-switch-mcp`) or select **Custom MCP Server**.

<figure>
  <img src="/images/registry.png" alt="Node804 Server Registry page">
  <figcaption>Registering a server from the Node804 Server Registry or checking GitHub Releases for updates.</figcaption>
</figure>

## 2. Linear setup on the Configuration tab

After registering, the **Configuration** tab guides you through setup in one linear flow via the right-hand **Setup & test** sidebar:

1. **Install package:** Click **Install package** to provision an isolated Python or npm environment with live progress tracking (progress survives page navigation).
2. **Save configuration:** Fill in **1. Environment**, **2. Secrets**, and **3. Config files**, then click **Save configuration**. For `per-user` servers, enter shared settings under `Global configuration` and user-specific credentials under each user's owner view.
3. **Enable server:** Review the exact approved command and click **Enable server**.
4. **Test configuration:** Click **Test configuration** to verify startup, `GatewayKeyring` injection, and MCP handshake. Any startup error or `stderr` output (with secrets redacted) appears under **Last test log**.

<figure>
  <img src="/images/config-wizard.png" alt="Server configuration wizard and linear Setup & test sidebar">
  <figcaption>Guided configuration wizard with the linear Setup &amp; test sidebar.</figcaption>
</figure>

## 3. Discover tools & assign roles

Click **Next: Discover tools & roles →** (or open the **Tool access** tab):

1. Click **Discover tools** to query `tools/list` from the running server.
2. Assign an existing role or create a new role (for example `switch-operator`).
3. Check the tools that role may discover and invoke, then click **Save tool access**.

## 4. Grant user access

Open **Users**, select a user (or create a local user), check the **Roles** and **Allowed MCP servers** they can access, and save. The user can now enable the server in **My servers** (`/my`) and connect their AI client.
