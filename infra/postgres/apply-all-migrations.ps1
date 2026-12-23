# Day 7 Helper: Apply all PostgreSQL 17 SQL migrations in strict order using app_migrator
param(
    [string]$ContainerName = "sanad-postgres",
    [string]$DatabaseName = "sanad_db",
    [string]$MigratorUser = "app_migrator"
)

$ErrorActionPreference = "Stop"
$migrationsDir = Join-Path $PSScriptRoot "migrations"
$files = Get-ChildItem -Path $migrationsDir -Filter "*.sql" | Sort-Object Name

foreach ($file in $files) {
    Write-Host "Applying migration: $($file.Name)..." -ForegroundColor Cyan
    Get-Content $file.FullName -Raw | docker exec -i $ContainerName psql -v ON_ERROR_STOP=1 -U $MigratorUser -d $DatabaseName
    if ($LASTEXITCODE -ne 0) {
        throw "Migration failed: $($file.Name)"
    }
}

Write-Host "All Week 1 PostgreSQL RLS migrations applied successfully." -ForegroundColor Green
