$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path '.\ysn.exe')) { throw 'ysn.exe not found; run win\build.ps1' }

$status = 0
foreach ($line in Get-Content 'tests\golden\corpus.txt') {
    if (-not $line.Trim()) { continue }
    if ($line.TrimStart().StartsWith('#')) { continue }
    $parts = $line -split '\s+', 2
    if ($parts.Count -ne 2) { continue }
    $file = $parts[0]
    $digest = $parts[1].Trim()
    & .\ysn.exe --quiet --expect-digest $digest $file 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "PASS  golden $file"
    } else {
        Write-Host "FAIL  golden $file"
        $status = 1
    }
}
exit $status
