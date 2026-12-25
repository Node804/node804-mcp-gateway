---
title: "Launch arguments & external manifests"
weight: 80
---

Every custom registration source (`uvx`, `pip`, `npx`, `git`, `docker`, and `local`) includes a collapsible **Launch arguments** section (`<details class="advanced">`) on the registration form. Use it to pass command-line arguments and to import configuration metadata—including pasting a `node.yaml` manifest for servers that are not in the curated registry.

![Expanded Launch arguments section on the registration form](/images/launch-arguments.png)

## 1. Arguments as a JSON array (`source_args`)

Provide command-line arguments passed after the package, image, or executable in JSON array syntax. The gateway never invokes a shell; each array element becomes a literal argument.

**Example:**

```json
["--transport", "stdio", "--read-only"]
```

## 2. Import `.env.example` (`env_example`)

Paste the contents of a repository's `.env.example` file to pre-populate environment variable keys, descriptions (from leading comments), and default values.

**Example:**

```dotenv
# Target controller hostname
MSA_HOST=10.0.0.10
# API request timeout in seconds
MSA_API_TIMEOUT=30
```

## 3. Import MCP `server.json` (`server_json`)

Paste an official MCP Registry `server.json` document to import `environmentVariables` and `packageArguments` / `runtimeArguments` into the server's configuration fields.

**Example:**

```json
{
  "name": "io.github.example/demo-mcp",
  "packages": [
    {
      "registryType": "pypi",
      "identifier": "demo-mcp",
      "version": "1.0.0",
      "environmentVariables": [
        {
          "name": "DEMO_API_TOKEN",
          "description": "API token for Demo service",
          "isRequired": true,
          "isSecret": true
        }
      ]
    }
  ]
}
```

## 4. Import Smithery config (`smithery_yaml`)

Paste a `smithery.yaml` file (or its `startCommand.configSchema` block) to import JSON Schema-defined configuration properties into the gateway's guided Configuration wizard.

**Example:**

```yaml
startCommand:
  type: stdio
  configSchema:
    type: object
    required: [apiKey]
    properties:
      apiKey:
        type: string
        title: API Key
      region:
        type: string
        default: us-east-1
```

## 5. Import Node804 manifest (`node_yaml`)

Paste a full `node804/mcp-manifest/v1` manifest (`node.yaml`) directly into the registration form. This is especially useful when registering a **Git repository** or **Local executable** server that is not listed in the curated Node804 Registry, or when you want to attach structured `configFiles`, per-user vs. shared `scope`, `keyring` or `env`/`file` secret injection, and UI groups without waiting for a registry update.

> [!TIP]
> When registering from a Git repository, the gateway does not automatically execute or parse files from the remote repository during registration—paste the repository's `node.yaml` here so you can inspect and approve its exact configuration before saving.

**Example (`node.yaml` paste-in):**

```yaml
schema: node804/mcp-manifest/v1
id: dev.example/custom-switch-mcp
title: Custom Switch MCP
description: Read-only MCP server for lab network switches
runtime:
  type: local
  identifier: /usr/local/bin/switch-mcp
  version: "1.0.0"
  runner: exec
  transport: stdio
mode: per-user
allowedModes: [per-user]
env:
  - name: SWITCH_TIMEOUT
    description: SSH command timeout in seconds
    format: number
    default: "15"
    scope: shared
  - name: SWITCH_PASSWORD
    description: Switch login password
    secret: true
    scope: per-user
```

## Precedence when multiple sections are filled

If you provide multiple import inputs on the same form, the gateway parses `.env.example`, `server.json`, `smithery.yaml`, and `node.yaml` during server creation and merges the resulting manifest/schema metadata into the saved server definition. For servers that need structured `configFiles` or secret-injection rules, **Import Node804 manifest (`node.yaml`)** provides the richest configuration experience.
