---
title: "npm Package (npx)"
description: "Registering and isolating Node.js / npm MCP servers."
weight: 40
---

Use **npm package · `npx`** (`npx`) to register Node.js MCP servers distributed on npm (including scoped packages such as `@modelcontextprotocol/server-filesystem`).

<figure>
  <img src="/images/source-npx.png" alt="Registering an npm package with npx">
  <figcaption>Custom server form with npm package · npx selected.</figcaption>
</figure>

## Fields

* **Package or image reference:** npm package name or `npx -y @scope/pkg@version`.
* **Exact version:** Pinned npm version (e.g. `2025.3.28`).

## Launch arguments

Expand **Launch arguments** to pass CLI arguments (for example allowed root directories) or import manifests:

* **Arguments as a JSON array:** e.g. `["C:\\data\\workspace"]`.
* **Import `.env.example` / `server.json` / `smithery.yaml` / `node.yaml`:** Pre-populates arguments, defaults, and secrets.

## Example

* **Display name:** `Filesystem MCP`
* **Server ID:** `fs-mcp`
* **Package or image reference:** `@modelcontextprotocol/server-filesystem`
* **Exact version:** `2025.3.28`
* **Arguments as a JSON array:** `["C:\\sandbox\\public"]`

Click **Install package** in **Setup & test** to install the package into an isolated `node-environments` directory with `--ignore-scripts`.
