---
title: "Docker / OCI Image"
description: "Registering containerized stdio MCP server images."
weight: 60
---

Use **Docker / OCI image** (`docker`) to record an OCI container image reference for an MCP server.

<figure>
  <img src="/images/source-docker.png" alt="Registering a Docker or OCI image">
  <figcaption>Custom server form with Docker / OCI image selected.</figcaption>
</figure>

## Fields

* **Package or image reference:** Full OCI image reference with an explicit tag or digest (for example `ghcr.io/example/mcp-server:1.2.0` or `@sha256:...`).

## Launch arguments

Expand **Launch arguments** to define arguments and import environment schemas:

* **Arguments as a JSON array:** Extra arguments appended after the container entrypoint.
* **Import `.env.example` / `server.json` / `smithery.yaml` / `node.yaml`:** Pre-populates environment variables, secret placeholders, and `configFiles`.

## Example

* **Display name:** `Containerized Fetch`
* **Server ID:** `fetch-oci`
* **Package or image reference:** `ghcr.io/modelcontextprotocol/fetch:0.6.2`
* **Arguments as a JSON array:** `[]`
