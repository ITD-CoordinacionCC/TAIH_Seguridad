# Aplica scripts/hospital_seguridad_migrations.sql al PostgreSQL instalado en Windows.
# Crea la base hospital_seguridad si no existe. El script es idempotente: se puede repetir.
param(
    [string]$Servidor = "localhost",
    [int]$Puerto = 5432,
    [string]$Usuario = "postgres",
    [string]$Base = "hospital_seguridad"
)
$ErrorActionPreference = "Stop"

$psql = (Get-Command psql -ErrorAction SilentlyContinue).Source
if (-not $psql) {
    $psql = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\psql.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $psql) { throw "No se encontró psql.exe. Instale PostgreSQL o agréguelo al PATH." }

$script = Join-Path $PSScriptRoot "hospital_seguridad_migrations.sql"
$env:PGPASSWORD = Read-Host "Contraseña de $Usuario en $Servidor`:$Puerto" -MaskInput
try {
    $existe = & $psql -h $Servidor -p $Puerto -U $Usuario -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '$Base'"
    if ($LASTEXITCODE -ne 0) { throw "No se pudo conectar a PostgreSQL." }
    if ($existe -ne "1") {
        Write-Host "Creando la base $Base..."
        & $psql -h $Servidor -p $Puerto -U $Usuario -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE $Base"
        if ($LASTEXITCODE -ne 0) { throw "No se pudo crear la base $Base." }
    }

    Write-Host "Aplicando $script..."
    # Get-Content quita el BOM UTF-8 que trae el script generado por EF Core.
    Get-Content $script -Raw -Encoding utf8 |
        & $psql -h $Servidor -p $Puerto -U $Usuario -d $Base -v ON_ERROR_STOP=1 -q -f -
    if ($LASTEXITCODE -ne 0) { throw "El script terminó con errores." }

    Write-Host "`nTablas en el esquema seguridad:"
    & $psql -h $Servidor -p $Puerto -U $Usuario -d $Base -c "\dt seguridad.*"
    & $psql -h $Servidor -p $Puerto -U $Usuario -d $Base -tAc "SELECT 'Migraciones aplicadas: ' || string_agg(""MigrationId"", ', ') FROM ""__EFMigrationsHistory"""
}
finally {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
}
