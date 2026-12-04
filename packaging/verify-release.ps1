$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'

$sums = Join-Path $dist 'SHA256SUMS-win64.txt'
if (-not (Test-Path $sums)) { throw "missing $sums" }

foreach ($line in Get-Content $sums) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $parts = $line -split '\s+', 2
    if ($parts.Count -ne 2) { throw "bad checksum line: $line" }
    $expected = $parts[0].ToLower()
    $name = $parts[1]
    $path = Join-Path $dist $name
    if (-not (Test-Path $path)) { throw "missing artifact: $name" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
    if ($actual -ne $expected) { throw "checksum mismatch: $name" }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipPath = Get-ChildItem $dist -Filter 'yanas-net-*-cli-win64.zip' |
           Select-Object -First 1
if (-not $zipPath) { throw 'no Windows CLI zip found' }

$zip = [IO.Compression.ZipFile]::OpenRead($zipPath.FullName)
try {
    $names = $zip.Entries | ForEach-Object { $_.FullName -replace '\\', '/' }
    foreach ($required in @('netsim.exe', 'RELEASE_NOTES.md', 'docs/QUICKSTART.md')) {
        if (-not ($names -contains $required)) {
            throw "Windows zip missing $required"
        }
    }
}
finally {
    $zip.Dispose()
}

Write-Host 'release checksums and Windows archive verified'
