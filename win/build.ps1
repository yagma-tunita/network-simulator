param([switch]$Clean, [switch]$Tools, [switch]$Gotest)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if ($Clean) {
        Remove-Item -Force netsim.exe -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force build\win -ErrorAction SilentlyContinue
        return
    }

    if ($Tools) {
        New-Item -ItemType Directory -Force -Path build | Out-Null
        Push-Location tools\ynstress
        try { & go build -o ..\..\build\ynstress.exe ./cmd/ynstress; if ($LASTEXITCODE -ne 0) { throw 'ynstress build failed' } } finally { Pop-Location }
        Push-Location tools\ynpcap
        try { & go build -o ..\..\build\ynpcap.exe ./cmd/ynpcap; if ($LASTEXITCODE -ne 0) { throw 'ynpcap build failed' } } finally { Pop-Location }
        return
    }

    if ($Gotest) {
        Push-Location tools\ynstress
        try { & go test ./...; if ($LASTEXITCODE -ne 0) { throw 'ynstress tests failed' } } finally { Pop-Location }
        Push-Location tools\ynpcap
        try { & go test ./...; if ($LASTEXITCODE -ne 0) { throw 'ynpcap tests failed' } } finally { Pop-Location }
        return
    }

    foreach ($tool in @('g++', 'gcc', 'windres')) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "$tool was not found on PATH"
        }
    }

    $objDir = Join-Path $root 'build\win'
    $luaObjDir = Join-Path $objDir 'lua'
    New-Item -ItemType Directory -Force -Path $luaObjDir | Out-Null

    $luaObjs = @()
    Get-ChildItem -Path third_party\lua -Filter *.c | ForEach-Object {
        $out = Join-Path $luaObjDir ($_.BaseName + '.o')
        Write-Host "CC $($_.Name)"
        & gcc -O2 -Ithird_party/lua -c $_.FullName -o $out
        if ($LASTEXITCODE -ne 0) { throw "gcc failed for $($_.Name)" }
        $luaObjs += $out
    }

    $res = Join-Path $objDir 'yanas_res.o'
    Write-Host 'WINDRES win\yanas.rc'
    & windres win\yanas.rc -O coff -o $res
    if ($LASTEXITCODE -ne 0) { throw 'windres failed' }

    $cpp = @()
    $cpp += @(Get-ChildItem -Path core,device,link,engine,topo,netstack -Recurse -Filter *.cpp | Select-Object -ExpandProperty FullName)
    $cpp += @(Get-ChildItem -Path app -Filter *.cpp | Select-Object -ExpandProperty FullName)
    $cpp += (Join-Path $root 'script\LuaScript.cpp')

    $compileArgs = @('-std=c++17', '-Wall', '-Wextra', '-O2',
              '-iquote', '.', '-DHAVE_LUA', '-Ithird_party/lua') +
            $cpp + $luaObjs + @($res, '-o', 'netsim.exe', '-lm')
    Write-Host 'LINK netsim.exe'
    & g++ @compileArgs
    if ($LASTEXITCODE -ne 0) { throw 'g++ failed' }

    Write-Host "built $root\netsim.exe"
}
finally {
    Pop-Location
}
