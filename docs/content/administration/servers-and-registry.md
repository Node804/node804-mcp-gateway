---
title: "Servers & Registry Sync"
description: "Registering catalog and custom servers, syncing GitHub Releases, and managing server lifecycle."
weight: 10
---

## Node804 Server Registry

The **Register a server** page (`/servers/new`) lists curated manifests from the [Node804 Server Registry](https://github.com/Node804/node804-mcp-registry).

### Updating the Registry from GitHub Releases

Click **Check GitHub Releases** to query `https://api.github.com/repos/Node804/node804-mcp-registry/releases/latest`. When a newer release is available, click **Update to `<tag>`** to download and extract `node804-mcp-catalog.tar.gz` into the gateway's local catalog directory (`<db-dir>/catalog/`).

You can also point `MCP_GATEWAY_CATALOG_DIR` at a local clone or extracted release directory.

## Custom Servers

Select **Custom MCP Server** on `/servers/new` to register any `uvx`, `pip`, `npx`, Git, Docker/OCI, or local executable, and optionally import `.env.example`, MCP `server.json`, `smithery.yaml`, or `node.yaml`.

## Approval & Enable Model

* **Saved means saved, not connected:** Registering or editing a server never starts its process.
* **Exact-command approval:** Enabling a server approves its exact command and argument list. Changing the executable or arguments withdraws approval until re-enabled.
* **Deleting a server:** Only **Gateway Admins** can delete a server on its **Settings** tab.
