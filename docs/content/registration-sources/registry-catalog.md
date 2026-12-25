---
title: "NODE804 Server Registry"
description: "Registering curated servers from the NODE804 Server Registry catalog."
weight: 10
---

Choosing a card under **From the Node804 Server Registry** on `/servers/new` pre-fills the server's display name, ID, package, pinned version, and declarative `node.yaml` manifest (environment variables, secrets, `GatewayKeyring` mappings, and structured config files).

<figure>
  <img src="/images/registry.png" alt="NODE804 Server Registry catalog">
  <figcaption>Curated catalog cards and GitHub Releases sync controls on /servers/new.</figcaption>
</figure>

## Fields

* **Display name & Server ID:** Pre-filled from the manifest (editable).
* **Registration source:** `NODE804 Server Registry` (`catalog`).
* **Registry server:** Selects which `node.yaml` from `MCP_GATEWAY_CATALOG_DIR` (or `<db-dir>/catalog/`) to apply.
* **Exact version:** Pinned version from `runtime.version`.
* **Credential mode:** `Per user` or `Global`.

## Launch arguments & manifest import

Even for a catalog server, you can expand **Launch arguments** to override or append:

* **Arguments as a JSON array:** Extra CLI flags (never pass secrets here).
* **Import `.env.example` / `server.json` / `smithery.yaml` / `node.yaml`:** Optional overlays applied on top of the catalog manifest when pasted.

## Example

1. Click **Network Switches** (`io.github.Node804/node804-switch-mcp`) on `/servers/new`.
2. Leave **Server ID** as `node804-switch` and **Credential mode** as `Per user`.
3. Click **Register server →**, then follow **Setup & test** (Install → Configure → Enable → Test).
