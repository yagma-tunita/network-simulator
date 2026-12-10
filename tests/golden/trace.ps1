$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root
if (-not (Test-Path '.\ysn.exe')) { throw 'ysn.exe not found; run win\build.ps1' }

$status = 0
$tmp = Join-Path $env:TEMP ("ysn-trace-" + [guid]::NewGuid().ToString('N') + '.jsonl')
foreach ($line in Get-Content 'tests\golden\traces.txt') {
    if (-not $line.Trim()) { continue }
    if ($line.TrimStart().StartsWith('#')) { continue }
    $parts = $line -split '\s+', 2
    if ($parts.Count -ne 2) { continue }
    $file = $parts[0]
    $digest = $parts[1].Trim()
    & .\ysn.exe --quiet --trace $tmp $file 2>&1 | Out-Null
    $got = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
    if ($got -eq $digest) {
        Write-Host "PASS  trace $file"
    } else {
        Write-Host "FAIL  trace $file (want $digest got $got)"
        $status = 1
    }
}
Remove-Item $tmp -Force -ErrorAction SilentlyContinue
exit $status
