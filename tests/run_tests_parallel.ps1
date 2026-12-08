param([int]$Jobs = 4)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path '.\netsim.exe')) {
    throw 'netsim.exe not found; run: powershell -ExecutionPolicy Bypass -File win\build.ps1'
}
if ($Jobs -lt 2) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $root 'tests\run_tests.ps1')
    exit $LASTEXITCODE
}

$netsim = Join-Path $root 'netsim.exe'
$jobList = @()
for ($i = 0; $i -lt $Jobs; $i++) {
    $jobList += Start-Job -ScriptBlock {
        param($rootPath, $idx, $count, $exe)
        $work = Join-Path $rootPath "build\pjobs\$idx"
        if (Test-Path $work) { Remove-Item $work -Recurse -Force }
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        Copy-Item (Join-Path $rootPath 'tests') (Join-Path $work 'tests') -Recurse -Force
        Set-Location $work
        $files = @(Get-ChildItem 'tests\*.txt' -File)
        $files += @(Get-ChildItem 'tests\*.lua' -File -ErrorAction SilentlyContinue)
        $n = 0
        $result = @()
        foreach ($file in $files) {
            if (($n % $count) -ne $idx) { $n++; continue }
            $n++
            $wantPath = [System.IO.Path]::ChangeExtension($file.FullName, '.want')
            if (-not (Test-Path $wantPath)) { continue }
            $want = ((Get-Content -Raw $wantPath).TrimEnd()) -replace "`r`n", "`n"
            $out = (& $exe -q $file.FullName 2>&1 | Out-String) -replace "`r`n", "`n"
            if ($out.Contains($want) -and -not $out.Contains('fatal:')) {
                $result += "PASS  $($file.Name)"
            } else {
                $result += "FAIL  $($file.Name)  (want: $want)"
                $result += $out
            }
        }
        $result
    } -ArgumentList $root, $i, $Jobs, $netsim
}

$status = 0
foreach ($job in $jobList) {
    $out = Receive-Job $job -Wait
    $out | ForEach-Object { Write-Host $_ }
    if (($out | Where-Object { $_ -like 'FAIL *' }).Count -gt 0) {
        $status = 1
    }
    Remove-Job $job
}
Remove-Item (Join-Path $root 'build\pjobs') -Recurse -Force -ErrorAction SilentlyContinue

foreach ($file in Get-ChildItem 'examples\*' -Include *.txt, *.lua, *.yn) {
    & .\netsim.exe -q $file.FullName 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Host "PASS  example $($file.Name)" }
    else { Write-Host "FAIL  example $($file.Name)"; $status = 1 }
}

exit $status
