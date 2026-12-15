# Instala (ou atualiza) o Capivara para Windows a partir da última versão no GitHub.
# Uso, no PowerShell:  irm https://raw.githubusercontent.com/mdollis/capivara/main/windows/install.ps1 | iex
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$url = 'https://github.com/mdollis/capivara/releases/latest/download/Capivara-Setup.exe'
$tmp = Join-Path $env:TEMP 'Capivara-Setup.exe'

Write-Host 'Baixando a última versão do Capivara...'
Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing

Get-Process -Name Capivara -ErrorAction SilentlyContinue | Stop-Process -Force
Write-Host 'Instalando...'
Start-Process -FilePath $tmp -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CURRENTUSER' -Wait
Remove-Item $tmp -Force -ErrorAction SilentlyContinue

$exe = Join-Path $env:LOCALAPPDATA 'Programs\Capivara\Capivara.exe'
if (-not (Test-Path $exe)) { throw 'A instalação não foi concluída.' }
Write-Host "Instalado em $exe"
Start-Process $exe
