# Testes no Windows: análises pela linha de comando, ações reais e imagens das telas.
param([Parameter(Mandatory)] [string] $Exe, [Parameter(Mandatory)] [string] $OutDir)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Exe = (Resolve-Path $Exe).Path
$failed = 0

function Invoke-Capivara([string[]] $ArgList, [int] $TimeoutSec = 600) {
    $p = Start-Process -FilePath $Exe -ArgumentList $ArgList -PassThru
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { $p.Kill(); return -999 }
    return $p.ExitCode
}

foreach ($m in 'junk', 'leftovers', 'unusedApps', 'security', 'processes') {
    $out = Join-Path $OutDir "scan-$m.txt"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $code = Invoke-Capivara @('--scan', $m, '--out', "`"$out`"")
    $last = if (Test-Path $out) { (Get-Content $out -Encoding UTF8 | Select-Object -Last 1) } else { 'sem saída' }
    Write-Host ("scan {0}: código {1} em {2:N1}s — {3}" -f $m, $code, $sw.Elapsed.TotalSeconds, $last)
    if ($code -ne 0 -or -not (Test-Path $out)) { $failed++ }
}

$work = Join-Path $env:TEMP 'capivara-selftest'
$code = Invoke-Capivara @('--selftest', "`"$work`"", '--out', "`"$(Join-Path $OutDir 'selftest.txt')`"")
Get-Content (Join-Path $OutDir 'selftest.txt') -Encoding UTF8 | ForEach-Object { Write-Host $_ }
if ($code -ne 0) { $failed++ }

$shots = Join-Path $OutDir 'telas'
$code = Invoke-Capivara @('--ui-smoke', "`"$shots`"")
$count = (Get-ChildItem $shots -Filter *.png -ErrorAction SilentlyContinue).Count
Write-Host "ui-smoke: código $code, $count imagens"
Get-Content (Join-Path $shots 'contraste.txt') -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "contraste: $_" }
if ($code -ne 0 -or $count -lt 10) { $failed++ }

if ($failed -gt 0) { Write-Error "$failed etapa(s) falharam" }
Write-Host 'Tudo certo.'
