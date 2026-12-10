$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$version = (Get-Content VERSION -Raw).Trim()
$rel = "$version-beta"
$iso = Join-Path $root "dist\yanas-net-$rel.iso"
$stage = Join-Path $root 'dist\iso-stage'
$pkg = Join-Path $stage "yanas-net-$rel"

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $pkg -Force | Out-Null

$assets = @(
    "yanas-net-$rel-setup.exe",
    "yanas-net-$rel-cli-win64.zip",
    "yanas-net-$rel-linux-x64.tar.gz",
    "yanas-net-$rel-src-win64.zip",
    "yanas-net-$rel-src-linux-x64.tar.gz",
    'SHA256SUMS.txt', 'RELEASE_NOTES.md'
)
foreach ($a in $assets) {
    $p = Join-Path $root "dist\$a"
    if (Test-Path $p) { Copy-Item $p $pkg }
}
$files = @('README.md', 'RELEASE_NOTES.md', 'CODE_SIGNING.md', 'LICENSE', 'COPYRIGHT', 'THIRD_PARTY_NOTICES.md',
           'SECURITY.md', 'VERSION', 'CHANGELOG.md')
foreach ($f in $files) {
    $p = Join-Path $root $f
    if (Test-Path $p) { Copy-Item $p $pkg }
}
$docs = Join-Path $root 'docs'
if (Test-Path $docs) { Copy-Item $docs (Join-Path $pkg 'docs') -Recurse }
Set-Content (Join-Path $pkg 'README_ISO.txt') @"
yanas net $version beta
This is a data ISO for offline distribution. It is not a bootable disc.
Windows: run yanas-net-$rel-setup.exe (license, install folder, user PATH).
Portable: unzip yanas-net-$rel-cli-win64.zip and run ysn.exe.
Verify: SHA256SUMS.txt.
"@

$fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate = 3
$fsi.VolumeName = 'YANAS_NET_010'
$fsi.Root.AddTree($stage, $false)
$result = $fsi.CreateResultImage()
$env:LIB=''
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class IsoStreamSaver
{
    public static void Save(object obj, string path)
    {
        IStream s = (IStream)obj;
        s.Seek(0, 0, IntPtr.Zero);
        byte[] buf = new byte[65536];
        IntPtr read = Marshal.AllocHGlobal(4);
        try
        {
            using(FileStream fs = File.Create(path))
            {
                while(true)
                {
                    s.Read(buf, buf.Length, read);
                    int n = Marshal.ReadInt32(read);
                    if(n <= 0) break;
                    fs.Write(buf, 0, n);
                }
            }
        }
        finally { Marshal.FreeHGlobal(read); }
    }
}
"@
if (Test-Path $iso) { Remove-Item $iso -Force }
[IsoStreamSaver]::Save($result.ImageStream, $iso)
[System.Runtime.InteropServices.Marshal]::ReleaseComObject($result) | Out-Null
[System.Runtime.InteropServices.Marshal]::ReleaseComObject($fsi) | Out-Null
[GC]::Collect()
[GC]::WaitForPendingFinalizers()
Remove-Item $stage -Recurse -Force

Write-Host "wrote $iso"
