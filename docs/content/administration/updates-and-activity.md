---
title: "Updates & Activity"
description: "Checking PyPI/npm for server package updates and reviewing audit logs."
weight: 40
---

## Checking for Server Package Updates

On any PyPI (`catalog`, `pip`, `uvx`) or npm (`npx`) server's **Settings** tab, click **Check for updates** (`POST /servers/{id}/check-updates`) to query PyPI or the npm registry for the latest published version and compare it against the pinned version. Updates are never installed automatically.

## Activity & Agent Tool Calls

The **Activity** page (`/activity`, Gateway Admins only) records:

* **Change history:** Registrations, configuration saves, approvals, enables/disables, role/user updates, and catalog updates (never secret values).
* **Agent tool calls:** Caller subject, server ID, tool name, allow/refuse decision, and outcome (never arguments, tool outputs, tokens, or secrets).
