# Spec: Gateway Admin vs. MCP Server Admin Roles (`server-admin-roles`)

- **Status:** Draft (implementing)

## Observable Behavior

1. **Three Management UI Roles**
   - **Gateway Admin** (`session.admin == true`, via startup admin credential, OIDC `admin_role`, or `userRecord.GatewayAdmin == true`):
     - Full access to all Management UI routes: register servers (`/servers/new`, `POST /servers`), delete servers (`POST /servers/{id}/delete`), manage all servers, manage users (`/users*`), assign servers and admin roles to users, manage global `/roles*`, `/idp*`, `/tokens*`, `/catalog/*`, and `/activity`.
   - **MCP Server Admin** (`userRecord.ManagedServers` non-empty, `GatewayAdmin == false`):
     - Can view `/` and `/servers` filtered to only their assigned `ManagedServers` (plus `/my`).
     - Can view and manage **only** servers in their `ManagedServers`: edit settings (excluding delete), view/edit global and per-user configuration, run configuration tests, install packages, check updates, enable/disable, discover tools, add new tool access roles (`POST /servers/{id}/roles`), and assign tools to roles (`POST /servers/{id}/tools`).
     - Cannot register new servers, delete servers, access unassigned servers, manage users, access global `/roles*`, `/idp*`, `/tokens*`, `/catalog/*`, or `/activity`.
   - **Regular User** (`GatewayAdmin == false`, `ManagedServers` empty):
     - Can access `/my` and `/my/servers/{id}/select`, `/my/servers/{id}/configuration` for their own account only.
     - Cannot access `/`, `/servers*`, `/users*`, `/roles*`, `/idp*`, `/tokens*`, `/catalog/*`, or `/activity`.

2. **User Assignment**
   - Only **Gateway Admins** can create/remove users or assign `AllowedServers`, `ManagedServers`, `Roles`, or `GatewayAdmin` on `/users` and `/users/{subject}`.

## Refusal & Security Tests

- Regular user receives `403` on `/`, `/servers`, `/servers/{id}`, `/servers/new`, `/users`, `/roles`, and `/servers/{id}/configuration`.
- MCP Server Admin receives `403` on `/servers/new`, `POST /servers`, `POST /servers/{id}/delete`, `/users`, `/users/{subject}`, `/roles`, `/idp`, `/tokens`, `/catalog/check`, and any `/servers/{unassigned-id}*` route.
- MCP Server Admin succeeds (`200`/`303`) on assigned server's `/servers/{id}`, global + per-user `/configuration`, `/enable`, `/roles`, and `/tools`.
- Server Admin's `/` and `/servers` overview hides unassigned servers.
