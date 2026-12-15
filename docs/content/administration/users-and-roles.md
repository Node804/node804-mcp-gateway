---
title: "Users, Server Admins & Roles"
description: "Gateway Admin vs. MCP Server Admin permissions, user profiles, and per-tool role grants."
weight: 30
---

## Administrative Roles

MCP Gateway separates platform administration from per-server administration:

| Role | What they can do |
| --- | --- |
| **Gateway Admin** | Full access: register and delete servers, manage all servers, add/remove/edit users, assign users to servers and admin roles, manage global `/roles`, `/idp`, `/tokens`, `/catalog/*`, and `/activity`. |
| **MCP Server Admin** | Manage **only** the MCP servers assigned to them by a Gateway Admin: edit settings (no delete), edit global and per-user configuration, install/enable/disable/test, discover tools, add tool access roles, and assign tools to roles on their assigned servers. |
| **Regular User** | Access `/my` only to toggle their own servers and manage their own personal credentials. |

<figure>
  <img src="/images/users-roles.png" alt="Users and user profile management">
  <figcaption>Assigning Gateway Admin, MCP Server Admin, roles, and allowed MCP servers on a user profile.</figcaption>
</figure>

## Assigning Tool Access

1. On a server's **Tool access** tab, assign an existing role or add a new role.
2. Check the tools each role may discover and call, and click **Save tool access**.
3. You can also manage role grants across servers from the **Roles** page (`/roles` → `/roles/{role}/servers/{id}`).
4. On a user's profile (`/users/{subject}`), check both the **Assigned roles** and **Allowed MCP servers** the user may access (default-deny: unchecked servers are inaccessible).
