# HPE MSA integration experiment

Authorized source: https://github.com/Node804/node804-hpe-msa
Pinned revision: ff957ccfeb9f73e0c8eefbc24423479319ff8234 (version 0.1.0).

## Acceptance criteria

Run the unmodified Python server as a real stdio child behind Laravel HTTP.
Expose only server_status, list_arrays and check_connectivity, with explicit
gateway role grants. Deny all other upstream tools before starting a child.

Two gateway users must resolve different encrypted usernames/passwords and
array labels. A shared endpoint and CA may be fixed globally, while credentials
remain mandatory per user. Explicit global registrations remain supported.

Use a loopback HTTPS MSA simulator with certificate verification enabled. Its
login route must observe the expected per-user credential digest and its
show/system response must be returned through the real Python MCP server.
Never contact a real array, disable TLS verification, invoke the setup wizard,
or use the developer's keychain, home configuration, proxy or .env files.

Verify missing personal credentials and attempted overrides of globally fixed
fields are refused without an upstream process. Keep the original fixture suite
passing. Python integration is explicitly opt-in and fails when requested with
an invalid interpreter; default tests must visibly report any integration skip.

## Dependency boundary

Use Python 3.13 in an ignored repository-local virtual environment, the pinned
source, and a hashed dependency lock. No global runtime replacement, Claude
configuration edits, skill installation, or upstream repository modifications.

## Results

Executed on Windows amd64 using repository-local Python 3.13.18, HPE MSA 0.1.0
at the pinned revision, Python MCP 1.30.0 and NODE804 toolkit 0.1.0.
The unmodified upstream source was installed as a wheel, not patched or replaced
with a fake MCP server. Only its array endpoint was simulated.

The real-Python integration test passed in 3.40s during the full check. Concurrent
Alice/Bob calls each returned their own array label and username, authenticated
with their own SHA-256 login digest, and returned their own simulated system
name. Each simulator identity recorded exactly one login and one show/system
read. Global mode used the global account; missing personal passwords, fixed-host
overrides and role-forbidden calls launched no child process. No password was
written into arrays.json, and the adapter used private home/config directories
and the null keyring backend. All child processes were reaped.

The original suite plus three profile tests passed: child environment/file
isolation, refusal of external targets/secret-fallback policy, and encrypted MSA
field persistence. The Go vulnerability scan and PyPA pip-audit of the isolated
Python site-packages reported no known vulnerabilities at execution time.
The final combined `scripts/check-msa.ps1` exited 0, including the non-skipped
real-server test (3.35s), demo and both dependency audits. The original demo also
passed. Linux amd64 cross-compilation passed (29,432,725 bytes); Linux execution
and race instrumentation remain unverified. Upstream source remained clean.

This experiment does not provide hardware compatibility, OIDC, production key
custody, broad upstream tool-schema forwarding, or OS process sandboxing evidence.
MSA's existing protocol puts a credential digest in the upstream login URL; the
simulator records counts without logging those paths. This does not change the
gateway rule against accepting client credentials in URLs.

## Run on Windows

```powershell
./scripts/prepare-msa.ps1
go run ./cmd/spike --hpe-msa
./scripts/check-msa.ps1
```

Preparation is rerunnable: verifies the source revision/cleanliness, provisions
repository-local Python/uv, installs hashed runtime dependencies, and builds the
pinned source using its declared Hatchling backend. Build-isolation tools are
resolved by uv and are not included in the runtime dependency lock.

No setup wizard is invoked. Source, runtimes and virtual environments are ignored
under `.spike/`. The runtime lock is Windows/Python-3.13-specific. The demo creates
and removes its encrypted database, test CA and per-call arrays.json files.

The integration check sets MCP_GATEWAY_MSA_PYTHON explicitly so the real-server
test cannot silently skip. A default `go test -v ./...` reports its skip if that
variable is absent. The original synthetic demo remains `go run ./cmd/spike`.

## Recommendation

The real Python MCP server works through the Laravel Go adapter without upstream
code changes. This supports continuing with Laravel Go; it does not accept the
stack or establish production readiness. Keep OIDC and Linux isolation as the
next engineering checks, with a management UI still unbuilt.
