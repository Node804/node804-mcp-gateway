$ErrorActionPreference = 'Stop'
$env:GOTOOLCHAIN = 'go1.27.5'

& go run ./scripts/check
if ($LASTEXITCODE -ne 0) { throw "go run ./scripts/check failed ($LASTEXITCODE)" }
