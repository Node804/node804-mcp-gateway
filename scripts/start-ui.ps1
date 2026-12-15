# Windows local-development launcher. The database key is protected with the
# current Windows user's DPAPI key; it is never printed or stored in plaintext.
param([string]$Listen = '127.0.0.1:8080')
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath './go.mod')) { throw 'Run from the repository root.' }

$previousKey = $env:MCP_GATEWAY_KEY
$previousPassword = $env:MCP_GATEWAY_ADMIN_PASSWORD
try {
    if (-not $env:MCP_GATEWAY_KEY) {
        Add-Type -AssemblyName System.Security
        $storage = Join-Path $PWD 'storage'
        [System.IO.Directory]::CreateDirectory($storage) | Out-Null
        $keyPath = Join-Path $storage 'management-key.dpapi'
        if (-not [System.IO.File]::Exists($keyPath)) {
            $keyBytes = New-Object byte[] 32
            $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $generator.GetBytes($keyBytes) } finally { $generator.Dispose() }
            $protected = [System.Security.Cryptography.ProtectedData]::Protect($keyBytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
            # CreateNew refuses an accidental concurrent first-run overwrite.
            $stream = [System.IO.File]::Open($keyPath, [System.IO.FileMode]::CreateNew)
            try { $stream.Write($protected, 0, $protected.Length) } finally { $stream.Dispose() }
            [Array]::Clear($keyBytes, 0, $keyBytes.Length)
        }
        $protected = [System.IO.File]::ReadAllBytes($keyPath)
        $keyBytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        $env:MCP_GATEWAY_KEY = 'base64:' + [Convert]::ToBase64String($keyBytes)
        [Array]::Clear($keyBytes, 0, $keyBytes.Length)
    }
    if (-not $env:MCP_GATEWAY_ADMIN_PASSWORD) {
        $securePassword = Read-Host 'Choose the administrator password for this run (16–72 bytes)' -AsSecureString
        $env:MCP_GATEWAY_ADMIN_PASSWORD = [System.Net.NetworkCredential]::new('', $securePassword).Password
    }
    & go run ./cmd/gateway -dev-local-auth -listen $Listen
    if ($LASTEXITCODE -ne 0) { throw 'Management UI stopped with an error.' }
} finally {
    $env:MCP_GATEWAY_KEY = $previousKey
    $env:MCP_GATEWAY_ADMIN_PASSWORD = $previousPassword
}
