---
title: "Managing Your Servers (/my)"
description: "How end users enable servers and store their personal credentials."
weight: 10
---

When a regular user (or a Server Admin) signs into the Management UI and opens **My servers** (`/my`), they see only the enabled servers that:

1. Are granted to at least one of their assigned **Roles**, **and**
2. Are checked under **Allowed MCP servers** on their user profile.

## Enabling and disabling for your account

Each server card displays its MCP endpoint URL (for example `http://127.0.0.1:8081/mcp/node804-switch`, or your public HTTPS URL when `MCP_GATEWAY_PUBLIC_MCP_URL` is set) and a toggle button:

* **Enable for my account** / **Disable for my account** controls whether your AI clients can discover or call that server through the gateway.

## Personal credentials

For servers in `per-user` mode, users can enter their own environment values and write-only secrets directly on `/my`. Personal values are encrypted at rest, never fall back to global or other users' credentials, and cannot override globally fixed environment variables.
