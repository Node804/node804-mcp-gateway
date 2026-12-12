# Spike security boundaries

This is synthetic-data evaluation code, including the real Python HPE MSA server
against a loopback simulator. Proposed security owner: Michael, pending
confirmation for the production project. No live IT systems or production secrets.

## Assets and trust boundaries

The management UI now persists encrypted server registrations, configuration
and role grants in a separate schema in its local SQLite database. The entry
point binds loopback only. A password provided at startup is bcrypt-hashed using
Laravel's hasher; it is not written to the database. Browser sessions are opaque,
hashed in memory, rotated at login, revocable at logout and expire after one hour.
Writes require a session CSRF token and pass origin protection. Login failures
are limited to five per IP per 15 minutes. Sessions do not survive restart.

The Windows development launcher protects the database key using current-user
DPAPI. This is local development custody, not a production recovery/rotation
design. The UI cannot execute configured commands, issue agent credentials,
provision identity accounts, or test a real array. Named owners are configuration
subjects only. Administrator passwords are entered at the terminal, not in URLs.

Bearer credentials identify fixture users. Upstream API keys and configuration
are stored as encrypted SQLite payloads. A separate in-memory key decrypts them.
The HTTP caller is untrusted; registration definitions are developer-controlled.
Child MCP processes and their results are untrusted, despite using a safe fixture.
Neither tool metadata nor returned text can add grants or launch other commands.

## Protections exercised

Authentication precedes process launch; session headers do not authenticate.
Tokens from another issuer instance, expired tokens and revoked tokens fail.
Role grants restrict discovery and invocation; no writes are registered.
Owner-bound ciphertext prevents changing row ownership to reveal another key.
Missing personal configuration never selects the global record.
Child processes receive only explicitly constructed environment fields.
Cross-origin POSTs are refused. Results containing the literal configured secret
are refused with a generic error. This last guard is defense in depth, not a
general data-loss-prevention mechanism: encodings or transformed secrets can evade it.

## Open work before production

| Gap | Required next evidence | Proposed owner / deadline |
| --- | --- | --- |
| OIDC and MCP OAuth interoperability | Real issuer, audience, scope, discovery, expiry and client tests | Michael / before stack adoption for production |
| Framework identity and authorization integration | Replace fixture issuer; evaluate framework policies and deny behavior | Michael / before production design approval |
| Real hardware behavior | Real HPE MSA stdio and fixed/user policies passed with a simulator; hardware-specific behavior remains unverified | Michael / before real IT connectivity |
| Runtime isolation | Linux process groups/container cleanup, resource/egress controls and malicious-child tests | Michael / before real IT connectivity |
| Key lifecycle | External key custody, rotation, restore, permissions and backups | Michael / before storing real keys |
| Audit / write safety | Attributed metadata without secrets; explicitly approved write tools and durable retry semantics | Michael / before writes are enabled |
| Development assurance | Independent tests/review, secret and static security scans, a first green CI run on GitHub (workflow added, not yet run) and branch protection requiring it | Michael / before production harness is claimed |
| Race detector | C toolchain or Linux CI run with race instrumentation | Michael / before concurrent production operation |

These are pending requirements, not accepted risks. No ASVS compliance or Agent804
level is earned by this experiment. Production requirements should select a
versioned ASVS baseline and threat-model the final deployment.
