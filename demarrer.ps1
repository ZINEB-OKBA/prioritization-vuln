<#
Démarre la plateforme et ouvre l'application.
  .\demarrer.ps1              démarrage normal
  .\demarrer.ps1 -Construire  après une modification du code
Aucune donnée n'est supprimée.
#>
param([switch]$Construire)
$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot

docker info *> $null
if ($LASTEXITCODE -ne 0) { Write-Host 'Docker Desktop n''est pas démarré. Lance-le puis recommence.' -ForegroundColor Red; exit 1 }
if (-not (Test-Path .env)) { Write-Host 'Fichier .env absent : copie .env.example en .env et remplis les valeurs.' -ForegroundColor Red; exit 1 }

$libre = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
if ($libre -lt 5) { Write-Host "Attention : il reste $libre Go sur C:. PostgreSQL et Docker peuvent s'arrêter si le disque se remplit." -ForegroundColor Yellow }

# Volume des données : créé au premier démarrage, jamais supprimé par docker compose
docker volume create vuln-prioritization-platform_vuln_pgdata | Out-Null

try {
    $modeles = (Invoke-RestMethod http://localhost:11434/api/tags -TimeoutSec 5).models.name
    if ($modeles -notcontains 'qwen2.5:3b') { Write-Host 'Modèle local absent. Pour les synthèses rédigées : ollama pull qwen2.5:3b' -ForegroundColor Yellow }
} catch { Write-Host 'Ollama est arrêté : l''assistant répondra sans synthèse rédigée.' -ForegroundColor Yellow }

$options = @('compose', 'up', '-d', '--wait', '--wait-timeout', '300')
if ($Construire) { $options += '--build' }
docker @options
if ($LASTEXITCODE -ne 0) { Write-Host 'Démarrage incomplet. Détail : docker compose ps, puis docker compose logs <service> --tail 40' -ForegroundColor Red; exit 1 }

$ligne = Get-Content .env | Select-String '^HTTP_PORT=(\d+)'
$port = if ($ligne) { $ligne.Matches[0].Groups[1].Value } else { '80' }
$adresse = if ($port -eq '80') { 'http://localhost' } else { "http://localhost:$port" }
Write-Host "Plateforme prête : $adresse" -ForegroundColor Green
Start-Process $adresse
