# SPDX-License-Identifier: Apache-2.0
param(
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSHA256
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$exe = (Resolve-Path -LiteralPath $Executable).Path
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $ExpectedSHA256) {
    throw 'Executable hash mismatch'
}
$dir = Join-Path ([System.IO.Path]::GetTempPath()) ('eva-identity-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    foreach ($profile in @('classical', 'composite')) {
        $prefix = Join-Path $dir $profile
        $argsForKeygen = @('keygen', '-name', $prefix)
        if ($profile -eq 'composite') { $argsForKeygen += '-pq' }
        & $exe @argsForKeygen
        if ($LASTEXITCODE -ne 0) { throw "$profile keygen failed" }
        & $exe identity-check -name $prefix
        if ($LASTEXITCODE -ne 0) { throw "$profile identity-check failed" }
        $privateHash = (Get-FileHash -LiteralPath "$prefix.key").Hash
        $publicHash = (Get-FileHash -LiteralPath "$prefix.pub").Hash
        & $exe @argsForKeygen
        if ($LASTEXITCODE -eq 0) { throw "$profile duplicate keygen unexpectedly succeeded" }
        if ((Get-FileHash -LiteralPath "$prefix.key").Hash -ne $privateHash -or
            (Get-FileHash -LiteralPath "$prefix.pub").Hash -ne $publicHash) {
            throw "$profile existing identity changed"
        }
        Write-Output "PASS $profile identity provisioning and verification"
    }
    Write-Output "PASS Windows offline identity acceptance; SHA256=$ExpectedSHA256"
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
