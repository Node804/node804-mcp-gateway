---
title: "GitHub or Git Repository"
description: "Recording a Git repository MCP server and pasting its node.yaml manifest."
weight: 50
---

Use **GitHub or Git repository** (`git`) to record an MCP server's source repository, pinned ref, and launch command.

> **Important:** Saving a Git registration **does not** clone the repository or automatically fetch a `node.yaml` from it. If the repository includes a `node.yaml`, paste it under **Launch arguments → Import Node804 manifest (`node.yaml`)**.

<figure>
  <img src="/images/source-git.png" alt="Registering a Git repository">
  <figcaption>Custom server form with GitHub or Git repository selected.</figcaption>
</figure>

## Fields

* **Git repository URL:** `https://...`, `ssh://git@host/repo.git`, or `git@host:repo.git` (no embedded credentials).
* **Commit, tag or branch:** Optional pinned tag (e.g. `v1.2.3`) or commit SHA.
* **Launch command:** The executable or interpreter command used to start the server once built/installed on the host.

## Launch arguments

Expand **Launch arguments** to specify:

* **Arguments as a JSON array:** e.g. `["-m", "my_mcp_server", "--stdio"]`.
* **Import `.env.example` / `server.json` / `smithery.yaml` / `node.yaml`:** Paste the repository's manifest or `.env.example` directly to pre-populate all configuration fields.

## Example

* **Display name:** `Internal Tooling MCP`
* **Server ID:** `internal-tools`
* **Git repository URL:** `https://github.com/example/internal-mcp.git`
* **Commit, tag or branch:** `v0.4.0`
* **Launch command:** `internal-mcp`
* **Arguments as a JSON array:** `["--stdio"]`
