---
title: "Python Package (uvx)"
description: "Registering and isolating PyPI MCP servers via uvx-style package references."
weight: 20
---

Use **Python package · `uvx`** (`uvx`) when registering a PyPI MCP server whose console entry point matches the package name (or when pasting a `uvx pkg==version` command).

<figure>
  <img src="/images/source-uvx.png" alt="Registering a Python package with uvx">
  <figcaption>Custom server form with Python package · uvx selected.</figcaption>
</figure>

## Fields

* **Package or image reference:** PyPI package name or full command such as `uvx mcp-server-fetch==0.6.2`.
* **Exact version:** Pinned version (for example `0.6.2`). Specify the version either in the package reference (`pkg==version`) or in this field, not both.
* **Credential mode:** `Per user` or `Global`.

## Launch arguments

Expand **Launch arguments** to configure CLI flags and import configuration schemas:

* **Arguments as a JSON array:** e.g. `["--stdio"]`.
* **Import `.env.example`:** Non-secret defaults populate global config; secret keys become write-only placeholders.
* **Import MCP `server.json`:** Imports `packageArguments` and `environmentVariables`.
* **Import Smithery config (`smithery.yaml`):** Imports declarative `configSchema` properties and secrets.
* **Import Node804 manifest (`node.yaml`):** Imports `args`, `env`, `keyring`, and `configFiles`.

## Example

* **Display name:** `Fetch MCP`
* **Server ID:** `fetch-mcp`
* **Package or image reference:** `mcp-server-fetch`
* **Exact version:** `0.6.2`
* **Arguments as a JSON array:** `[]`

After saving, click **Install package** in **Setup & test** to provision an isolated Python 3.13+ virtual environment.
