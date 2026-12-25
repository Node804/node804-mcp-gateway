---
title: "Python Package (pip / venv)"
description: "Registering PyPI MCP servers with a custom console entry point via pip."
weight: 30
---

Use **Python package · `pip` / virtual environment** (`pip`) when a PyPI package exposes a console script whose name differs from the package name (for example `node804-hpe-msa` or a multi-binary package).

<figure>
  <img src="/images/source-pip.png" alt="Registering a Python package with pip">
  <figcaption>Custom server form with Python package · pip / virtual environment selected, showing Launch command.</figcaption>
</figure>

## Fields

* **Package or image reference:** PyPI distribution name or `pip install pkg==version`.
* **Exact version:** Pinned PyPI version (e.g. `1.4.1`).
* **Launch command:** Console script entry point inside the virtual environment (defaults to the package name if left blank).

## Launch arguments

Under **Launch arguments**, you can supply:

* **Arguments as a JSON array:** Extra CLI flags passed to the entry point.
* **Import `.env.example` / `server.json` / `smithery.yaml` / `node.yaml`:** Pre-populates defaults, secret placeholders, and `configFiles` without running the package.

## Example

* **Display name:** `Freshservice MCP`
* **Server ID:** `freshservice`
* **Package or image reference:** `node804-freshservice-mcp`
* **Exact version:** `1.4.1`
* **Launch command:** `node804-freshservice-mcp`
* **Arguments as a JSON array:** `[]`
