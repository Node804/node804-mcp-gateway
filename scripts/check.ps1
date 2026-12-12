$ErrorActionPreference = 'Stop'
$env:GOTOOLCHAIN = 'go1.27.5'

function Invoke-GoCheck {
    param([string[]]$GoArguments)
    & go @GoArguments
    if ($LASTEXITCODE -ne 0) { throw "go $GoArguments failed ($LASTEXITCODE)" }
}

$unformatted = & gofmt -l cmd internal
if ($LASTEXITCODE -ne 0) { throw 'gofmt failed' }
if ($unformatted) { throw "Run gofmt on: $unformatted" }
Invoke-GoCheck -GoArguments @('mod', 'verify')
Invoke-GoCheck -GoArguments @('vet', './...')
Invoke-GoCheck -GoArguments @('test', '-count=1', '-v', './...')
Invoke-GoCheck -GoArguments @('run', 'golang.org/x/vuln/cmd/govulncheck@v1.11.0', './...')
