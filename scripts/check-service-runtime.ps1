# Inspect the staged PE without launching the service or changing the host.
param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path)

$ErrorActionPreference = 'Stop'
$service = Get-Item -LiteralPath $Path
if ($service -isnot [System.IO.FileInfo]) { throw "Expected a staged service file at $Path." }

$programFiles = ${env:ProgramFiles(x86)}
if (-not $programFiles) { $programFiles = $env:ProgramFiles }
if (-not $programFiles) { throw 'Program Files directory not found.' }
$vswhere = Join-Path $programFiles 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) { throw 'vswhere.exe not found.' }
# Read to completion before checking the exit code. Select-Object -First can stop the producer.
$candidates = @(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -find 'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe')
if ($LASTEXITCODE -ne 0) { throw "vswhere failed (exit $LASTEXITCODE)." }
$dumpbin = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
if (-not $dumpbin) { throw 'MSVC x64 dumpbin.exe not found; cannot verify service dependencies.' }

$report = & $dumpbin /nologo /dependents $service.FullName
if ($LASTEXITCODE -ne 0) { throw "dumpbin failed for $Path (exit $LASTEXITCODE)." }
$imports = @($report | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^\S+\.dll$' })
if ($imports -notcontains 'kernel32.dll') { throw "No recognizable service imports in $Path." }

# Windows 10/11 ship the UCRT. Versioned VC++ runtime DLLs are separate.
$runtime = $imports -match '^(?:vcruntime|msvcp|msvcr|concrt|vcomp|vccorlib|mfc[m]?)\d.*\.dll$'
if ($runtime) { throw "Staged service requires the VC++ Redistributable: $($runtime -join ', ')." }
Write-Host 'Staged service has no direct VC++ Redistributable imports.'
