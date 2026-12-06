<#
.SYNOPSIS
  Windows equivalent of the Makefile (same targets).  Usage:  .\make.ps1 up | seed | traffic ...
  Options:  .\make.ps1 traffic -Rps 30 -Duration 600 -Scenario daily
            .\make.ps1 logs -Service order-service
  Simulator: .\make.ps1 sim-up | sim-list | sim-active | sim-stop-all | sim-down
             .\make.ps1 sim-start -Scenario db_pool_exhaustion [-SimDuration 120] [-SimParams "delay_ms=500"]
             .\make.ps1 sim-stop  -Scenario db_pool_exhaustion
#>
param(
    [Parameter(Position = 0)] [string] $Target = "help",
    [double] $Rps = 6,
    [int] $Duration = 300,
    [string] $Scenario = "ramp-spike",
    [string] $Service = "",
    [int] $SimDuration = 0,
    [string[]] $SimParams = @()
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Set-EnvFlag([string] $Name, [string] $Value) {
    if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
    $lines = Get-Content ".env"
    $found = $false
    $out = foreach ($l in $lines) { if ($l -match "^$Name=") { $found = $true; "$Name=$Value" } else { $l } }
    if (-not $found) { $out += "$Name=$Value" }
    Set-Content -Path ".env" -Value $out -Encoding utf8
}

# Secrets docker-compose.yml requires (no default): generated when absent or empty, never printed.
function Initialize-Secrets {
    if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
    foreach ($k in @("REDIS_PASSWORD", "GRAFANA_ADMIN_PASSWORD")) {
        if (-not (Select-String -Path ".env" -Pattern "^$k=.+" -Quiet)) {
            $bytes = New-Object byte[] 24
            [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            Set-EnvFlag $k (($bytes | ForEach-Object { $_.ToString("x2") }) -join "")
            Write-Host "  generated $k in .env"
        }
    }
}

function SimCtl { docker compose exec -T incident-simulator python -m app.cli @args }

function Urls {
    Write-Host ""
    Write-Host "  API Gateway   http://localhost:8080/docs"
    Write-Host "  Grafana       http://localhost:3000   (GRAFANA_ADMIN_USER / GRAFANA_ADMIN_PASSWORD of .env)"
    Write-Host "  Prometheus    http://localhost:9090"
    Write-Host "  Loki          http://localhost:3100"
    Write-Host "  Tempo         http://localhost:3200"
    Write-Host "  Simulator     http://localhost:8085/docs   (.\make.ps1 sim-up)"
    Write-Host ""
}

switch ($Target) {
    "help" {
        Write-Host "Targets: up, down, restart, build, ps, logs, seed, traffic, traffic-bg, traffic-stop,"
        Write-Host "         test, integration-test, smoke-test, clean, reset, urls,"
        Write-Host "         sim-up, sim-down, sim-list, sim-active, sim-start, sim-stop, sim-stop-all, secrets"
    }
    "secrets"         { Initialize-Secrets }
    "up" {
        Initialize-Secrets
        docker compose up -d --build
        Urls
    }
    "down"            { docker compose --profile traffic --profile tools --profile simulator down --remove-orphans }
    "restart"         { docker compose restart api-gateway order-service payment-service inventory-service }
    "build"           { docker compose build }
    "ps"              { docker compose ps }
    "logs"            { if ($Service) { docker compose logs -f --tail=100 $Service } else { docker compose logs -f --tail=100 } }
    "seed"            { docker compose run --rm seeder }
    "traffic"         { docker compose run --rm --service-ports traffic python traffic_generator.py --rps $Rps --duration $Duration --scenario $Scenario }
    "traffic-bg"      { docker compose --profile traffic up -d traffic }
    "traffic-stop"    { docker compose --profile traffic stop traffic; docker compose --profile traffic rm -f traffic }
    "test"            { docker compose run --rm --no-deps tests pytest -q tests/unit }
    "integration-test"{ docker compose run --rm --no-deps tests pytest -q tests/integration }
    "smoke-test"      { docker compose run --rm --no-deps tests pytest -q -p no:cacheprovider tests/smoke }
    "clean"           { docker compose --profile traffic --profile tools --profile simulator down -v --remove-orphans }
    "reset"           { & $PSCommandPath clean; & $PSCommandPath up; & $PSCommandPath seed }
    "urls"            { Urls }
    "sim-up" {
        Initialize-Secrets
        Set-EnvFlag "INTERNAL_ADMIN_ENABLED" "true"
        docker compose --profile simulator up -d --build
        Write-Host ""
        Write-Host "  Incident simulator  http://localhost:8085/docs   (Authorization: Bearer <INTERNAL_ADMIN_TOKEN>)"
        Write-Host "  .\make.ps1 sim-list | sim-start -Scenario <id> | sim-active | sim-stop -Scenario <id>"
        Write-Host ""
    }
    "sim-down" {
        try { SimCtl stop-all } catch { Write-Warning "simulator not running" }
        docker compose --profile simulator stop incident-simulator
        docker compose --profile simulator rm -f incident-simulator
        Set-EnvFlag "INTERNAL_ADMIN_ENABLED" "false"
        docker compose up -d
    }
    "sim-list"        { SimCtl list }
    "sim-active"      { SimCtl active }
    "sim-start" {
        $cmd = @("start", $Scenario)
        if ($SimDuration -gt 0) { $cmd += @("--duration", "$SimDuration") }
        foreach ($p in $SimParams) { $cmd += @("--param", $p) }
        SimCtl @cmd
    }
    "sim-stop"        { SimCtl stop $Scenario }
    "sim-stop-all"    { SimCtl stop-all }
    default           { Write-Error "Unknown target '$Target'. Run .\make.ps1 help" }
}
