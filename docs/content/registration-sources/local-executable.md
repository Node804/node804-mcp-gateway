---
title: "Local executable"
weight: 70
---

Use the **Local executable** source (`local`) when an MCP server binary or script is already installed on the gateway host and you want the gateway to launch it directly without downloading packages or pulling containers.

![Local executable registration form](/images/source-local.png)

## When to use

- Internal or custom binaries compiled onto the gateway host.
- Pre-installed system packages or air-gapped environments where package managers (`uvx`, `pip`, `npx`) and container registries are unavailable.
- Local development builds you want to test behind the gateway's authentication and tool-access controls.

## Form fields

| Field | Description | Example |
| --- | --- | --- |
| **Source type** | Select **Local executable**. | `local` |
| **Server name** | Display name shown in the Management UI. | `Local Storage Probe` |
| **Executable path** | Absolute path or binary name on the gateway host. Must be an administrator-approved executable. | `/usr/local/bin/msa-mcp` or `C:\Tools\msa-mcp.exe` |
| **Mode** | **Shared** (one instance) or **Per-user** (isolated instance per user). | `Per-user` |

> [!NOTE]
> The gateway runs the approved executable directly as an argument list — never through a shell — and builds an explicit environment containing only the configured variables and minimal OS defaults.

## Launch arguments

Expand **Launch arguments** (`<details class="advanced">`) to pass CLI flags or import configuration schemas:

1. **Arguments as a JSON array** (`source_args`): Pass flags required by the binary, such as `["--stdio", "--read-only"]`.
2. **Import `.env.example`** (`env_example`): Pre-populate environment variables from a sample env file.
3. **Import MCP `server.json`** (`server_json`): Import variables and arguments from a `server.json` descriptor.
4. **Import Smithery config (`smithery.yaml`)** (`smithery_yaml`): Import schema-driven configuration fields.
5. **Import Node804 manifest (`node.yaml`)** (`node_yaml`): Paste a full `node.yaml` manifest to define typed environment variables, secrets, and structured `configFiles`.

See [Launch arguments & external manifests](/registration-sources/launch-arguments-and-manifests/) for full syntax and paste-in examples.

## Example

Registering a locally installed binary at `C:\Program Files\Node804\switch-mcp.exe`:

1. Choose **Local executable** in **Source type**.
2. Set **Server name** to `Lab Switch MCP`.
3. Set **Executable path** to `C:\Program Files\Node804\switch-mcp.exe`.
4. Open **Launch arguments** and set **Arguments as a JSON array** to:

```json
["--transport", "stdio", "--timeout", "30"]
```

5. Optionally paste a `node.yaml` manifest under **Import Node804 manifest (node.yaml)** to expose structured switch inventory and secret fields in the Configuration wizard, then click **Register server**.
