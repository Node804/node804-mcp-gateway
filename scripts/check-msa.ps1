$ErrorActionPreference = 'Stop'
$python = Join-Path $PWD '.spike/msa-venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Run ./scripts/prepare-msa.ps1 first.' }
$priorPython = $env:MCP_GATEWAY_MSA_PYTHON
try {
    $env:MCP_GATEWAY_MSA_PYTHON = $python
    & ./scripts/check.ps1
    if ($LASTEXITCODE -ne 0) { throw 'Gateway check failed.' }
    & go run ./cmd/spike --hpe-msa
    if ($LASTEXITCODE -ne 0) { throw 'HPE MSA demonstration failed.' }
    $env:UV_CACHE_DIR = Join-Path $PWD '.spike/uv-cache'
    & ./.spike/tools/bin/uv.exe tool run --from pip-audit==2.10.1 --python $python pip-audit --path .spike/msa-venv/Lib/site-packages --progress-spinner off
    if ($LASTEXITCODE -ne 0) { throw 'Python dependency audit failed.' }
} finally {
    $env:MCP_GATEWAY_MSA_PYTHON = $priorPython
}
