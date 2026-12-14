# Inspect the staged PE without launching the service or changing the host.
param([Parameter(Mandatory)][string]$Path)

$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$dumpbin = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -find 'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe' | Select-Object -First 1
if (-not $dumpbin) { throw 'MSVC x64 dumpbin.exe not found; cannot verify service dependencies.' }

$report = & $dumpbin /nologo /dependents (Get-Item -LiteralPath $Path).FullName
if ($LASTEXITCODE -ne 0) { throw "dumpbin failed for $Path (exit $LASTEXITCODE)." }
$imports = $report | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\S+\.dll$' }
if ($imports -notcontains 'kernel32.dll') { throw "No recognizable service imports in $Path." }

# Windows 10/11 ship the UCRT. Versioned VC++ runtime DLLs are separate.
$runtime = $imports -match '^(?:vcruntime|msvcp|msvcr|concrt|vcomp)\d.*\.dll$'
if ($runtime) { throw "Staged service requires the VC++ Redistributable: $($runtime -join ', ')." }
Write-Host 'Staged service has no direct VC++ Redistributable imports.'
