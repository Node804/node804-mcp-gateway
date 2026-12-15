---
title: "node.yaml Reference (v1)"
description: "Structure of node804/mcp-manifest/v1 manifests and how to contribute via GitHub PR."
weight: 10
---

Each server in the [NODE804 Server Registry](https://github.com/Node804/node804-mcp-registry) is defined by a declarative `node.yaml` (`schema: node804/mcp-manifest/v1`).

## Key Sections

* `runtime`: `type` (`pypi` | `npm` | `oci` | `local`), `identifier`, exact `version` (no ranges), `runner`, `entrypoint`, `transport: stdio`, optional `python`.
* `mode` / `allowedModes`: `per-user` or `shared` (`shared` is rejected if any field or secret has `scope: per-user`).
* `env[]` / `args[]`: typed environment variables and launch arguments with `scope`, `format`, `choices`, `default`, `fixed`, `secret`, `lockable`, and `hidden`.
* `keyring[]`: standalone `python-keyring` credentials (`service`, `username`, `description`, `scope`).
* `configFiles[]`: JSON/YAML config files with Draft 2020-12 `schema`, `x-node804-key` on mergeable arrays, `fieldScopes`, and `secrets[]` supporting `inject: env | file | keyring | inline`.

## Example (`inject: keyring`)

```yaml
configFiles:
  - id: switches
    format: json
    deliver: { env: SWITCH_SWITCHES_CONFIG }
    scope: shared
    default: { switches: [] }
    schema:
      type: object
      properties:
        switches:
          type: array
          x-node804-key: name
          items:
            type: object
            properties:
              name: { type: string }
              host: { type: string }
              username: { type: string }
              password: { type: string, writeOnly: true }
    fieldScopes:
      - { path: /switches/*/username, scope: per-user }
    secrets:
      - path: /switches/*/password
        scope: per-user
        inject: keyring
        keyringService: switch-mcp
        keyringUsername: "{name}"
```

## Contributing a Manifest

1. Fork [Node804/node804-mcp-registry](https://github.com/Node804/node804-mcp-registry).
2. Add `manifests/<namespace>/<server>/node.yaml`.
3. Validate with `python scripts/validate.py --write-index`.
4. Open a Pull Request on GitHub.
