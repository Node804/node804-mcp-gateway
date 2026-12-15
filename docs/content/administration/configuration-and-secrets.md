---
title: "Configuration, Secrets & Keyring"
description: "Shared vs. per-user configuration, write-only secrets, structured config files, and GatewayKeyring."
weight: 20
---

## Global vs. Per-User Mode

* **Global mode:** Every caller uses one shared configuration (`global`).
* **Per-user mode:** Shared settings (such as switch/array hostnames or TLS settings) live under `Global configuration`, while personal credentials (usernames, passwords, API keys) are stored per user under `<subject>`. Per-user callers **never** fall back to `global` secrets or another user's credentials.

## Write-Only Secrets & Diagnostics

* Secrets are encrypted at rest with AES-256-GCM (`MCP_GATEWAY_KEY`), masked in the UI, and preserved when left blank.
* **Test configuration** runs a real stdio handshake and records **Last test log** (including `stderr` on failure) with all configured secret values automatically replaced by `[REDACTED]`.

## `GatewayKeyring` (Python Keyring Backend)

Many Python MCP servers (`node804-switch`, `node804-prtg`, `node804-hpe-msa`, `node804-panos-mcp`) read credentials via `python-keyring` instead of environment variables or plaintext config files.

When a manifest declares `keyring:` entries or `configFiles[].secrets[]` with `inject: keyring`:

1. The gateway extracts secret fields (such as `/switches/*/password`) into per-instance keyring entries and strips plaintext passwords from the materialized JSON file.
2. At child launch, the gateway writes an isolated `gateway_keyring.py` + `0600` `.gateway-keyring.json` inside the instance's temp directory and sets `PYTHON_KEYRING_BACKEND=gateway_keyring.GatewayKeyring` and `PYTHONPATH`.
3. Child processes can read only that caller's configured `(service, username)` secrets, cannot write to the keyring, and never touch the host OS credential store.
