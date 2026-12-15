# 0003. Generic installed stdio servers use explicit command approval, per-user credential isolation, and sanitized upstream errors

- **Status:** Accepted on 2026-12-13 
- **Date:** 2026-12-13
- **Deciders:** Michael
- **Topics:** stdio-runtime, authorization, credentials, error-sanitization

## Context

After `0002` connected the MCP endpoint to the management store for HPE MSA,
the gateway needed to serve arbitrary administrator-installed stdio MCP servers
(such as `node804-freshservice-mcp`) without hardcoding per-server Python
adapters or leaking upstream diagnostics and credentials across callers.

## Decision

1. Generic local executables store an explicit absolute path, argument vector,
   credential mode (`global` or `per-user`), and encrypted environment/secret
   maps; no shell is ever invoked.
2. Administrator `Enable` approves the exact `[command, args...]` and mode;
   changing command, arguments, or mode atomically clears stored approval and
   `Enabled`, and restoring an earlier path never resurrects approval.
3. Explicit administrator `Discover tools` runs only after `Enable` and imports
   tool names with empty role lists; agent discovery and calls intersect with
   caller roles at request time.
4. Per-user mode requires the caller's own encrypted configuration record and
   merges shared non-overridable values; missing personal configuration never
   falls back to `global`.
5. Upstream application errors (`IsError`) are replaced with a fresh generic
   tool error before serialization, discarding upstream content, metadata, and
   structured data.

## Consequences

New stdio servers can be onboarded without gateway code changes, while
administrators retain exact-command approval and per-caller isolation.
Upstream error payloads cannot leak secrets or internal stack traces, at the
cost of operators inspecting Activity logs or server diagnostics locally.

## Evidence

[0003-installed-stdio-isolation](../evidence/0003-installed-stdio-isolation.md)
