# Windows-only bootstrap for the pinned real-server integration. No global installs.
$ErrorActionPreference = 'Stop'
$revision = 'ff957ccfeb9f73e0c8eefbc24423479319ff8234'
if (-not (Test-Path -LiteralPath './go.mod')) { throw 'Run from the repository root.' }

if (-not (Test-Path -LiteralPath './.spike/tools/bin/uv.exe')) {
    & python -m pip install --disable-pip-version-check --only-binary=:all: --target .spike/tools uv==0.13.15
    if ($LASTEXITCODE -ne 0) { throw 'Local uv bootstrap failed.' }
}
if (-not (Test-Path -LiteralPath './.spike/node804-hpe-msa/.git')) {
    & git clone --no-checkout https://github.com/Node804/node804-hpe-msa.git .spike/node804-hpe-msa
    if ($LASTEXITCODE -ne 0) { throw 'Source clone failed.' }
    & git -C .spike/node804-hpe-msa checkout --detach $revision
    if ($LASTEXITCODE -ne 0) { throw 'Pinned source checkout failed.' }
}
$actual = & git -C .spike/node804-hpe-msa rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $actual -ne $revision) { throw 'Source revision differs from the reviewed pin; refusing to overwrite it.' }
$dirty = & git -C .spike/node804-hpe-msa status --porcelain
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Source has local changes; refusing to build an unreviewed revision.' }

$env:UV_PYTHON_INSTALL_DIR = Join-Path $PWD '.spike/python'
$env:UV_CACHE_DIR = Join-Path $PWD '.spike/uv-cache'
& ./.spike/tools/bin/uv.exe python install 3.13.18
if ($LASTEXITCODE -ne 0) { throw 'Python provisioning failed.' }
if (-not (Test-Path -LiteralPath './.spike/msa-venv/Scripts/python.exe')) {
    & ./.spike/tools/bin/uv.exe venv --python 3.13.18 --managed-python .spike/msa-venv
    if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
}
& ./.spike/tools/bin/uv.exe pip install --python .spike/msa-venv/Scripts/python.exe --require-hashes --only-binary=:all: -r integration/hpe-msa/requirements-windows-py313.lock
if ($LASTEXITCODE -ne 0) { throw 'Locked dependencies failed to install.' }
& ./.spike/tools/bin/uv.exe pip install --python .spike/msa-venv/Scripts/python.exe --no-deps .spike/node804-hpe-msa
if ($LASTEXITCODE -ne 0) { throw 'Pinned HPE MSA source build failed.' }
Write-Output 'HPE MSA test environment ready. Run ./scripts/check-msa.ps1 or go run ./cmd/spike --hpe-msa.'
