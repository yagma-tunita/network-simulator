$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$version = (Get-Content VERSION -Raw).Trim()
$rel = "$version-beta"
$setup = Join-Path $root "dist\yanas-net-$rel-setup.exe"
$stage = Join-Path $root 'dist\installer-payload'
$zip = Join-Path $root 'dist\installer-payload.zip'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    throw "C# compiler not found at $csc"
}

if (-not (Test-Path (Join-Path $root 'ysn.exe'))) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $root 'win\build.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'ysn.exe build failed' }
}

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
Copy-Item (Join-Path $root 'ysn.exe') $stage
Copy-Item (Join-Path $root 'docs') $stage -Recurse
Copy-Item (Join-Path $root 'examples') $stage -Recurse
$files = @(
    'README.md', 'RELEASE_NOTES.md', 'CODE_SIGNING.md', 'LICENSE', 'COPYRIGHT',
    'THIRD_PARTY_NOTICES.md', 'SOURCE-CODE.md', 'CONTRIBUTING.md',
    'SECURITY.md', 'VERSION', 'CHANGELOG.md'
)
foreach ($f in $files) {
    $p = Join-Path $root $f
    if (Test-Path $p) { Copy-Item $p $stage }
}

if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force

New-Item -ItemType Directory -Path (Join-Path $root 'dist') -Force | Out-Null
& $csc /nologo /target:winexe /platform:x64 /optimize+ `
    "/win32icon:$(Join-Path $root 'win\yanas.ico')" `
    "/out:$setup" `
    "/resource:$zip,yanas.payload.zip" `
    (Join-Path $root 'packaging\installer\Installer.cs') `
    /reference:System.dll `
    /reference:System.Drawing.dll `
    /reference:System.Windows.Forms.dll `
    /reference:System.IO.Compression.dll `
    /reference:System.IO.Compression.FileSystem.dll
if ($LASTEXITCODE -ne 0) {
    throw 'installer compilation failed'
}

Remove-Item $stage -Recurse -Force
Remove-Item $zip -Force
Write-Host "wrote $setup"
