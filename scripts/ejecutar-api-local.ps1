# Ejecuta la API contra el PostgreSQL instalado en Windows (sin Docker).
# Pide la contraseña de la base; si la tabla usuario está vacía, pide los datos del administrador inicial.
param(
    [string]$Servidor = "localhost",
    [int]$Puerto = 5432,
    [string]$Usuario = "postgres",
    [string]$Base = "hospital_seguridad",
    # Cadena opcional de una réplica de solo lectura; vacía = las consultas usan la primaria.
    [string]$ConexionReplica = ""
)
$ErrorActionPreference = "Stop"
$raiz = Split-Path $PSScriptRoot -Parent

$psql = (Get-Command psql -ErrorAction SilentlyContinue).Source
if (-not $psql) {
    $psql = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\psql.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $psql) { throw "No se encontró psql.exe." }

$password = Read-Host "Contraseña de $Usuario en $Servidor`:$Puerto" -MaskInput
$env:PGPASSWORD = $password
try {
    $usuarios = & $psql -h $Servidor -p $Puerto -U $Usuario -d $Base -tAc "SELECT count(*) FROM seguridad.usuario"
    if ($LASTEXITCODE -ne 0) { throw "No se pudo leer seguridad.usuario. ¿Se aplicaron las migraciones (scripts\aplicar-migraciones-local.ps1)?" }
}
finally { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue }
Write-Host "Usuarios registrados: $usuarios"

$env:ConnectionStrings__Seguridad = "Host=$Servidor;Port=$Puerto;Database=$Base;Username=$Usuario;Password=$password"
if ($ConexionReplica) { $env:ConnectionStrings__SeguridadLectura = $ConexionReplica }

# Llave RS256 de desarrollo: se genera una sola vez en secretos\ (ignorado por git) y se reutiliza,
# para que la llave pública de /.well-known/jwks.json no cambie entre reinicios.
$llaveJwt = Join-Path $raiz "secretos\jwt-dev-privada.pem"
if (-not (Test-Path $llaveJwt)) {
    New-Item -ItemType Directory -Force (Split-Path $llaveJwt) | Out-Null
    $rsa = [Security.Cryptography.RSA]::Create(3072)
    try { Set-Content -Path $llaveJwt -Value $rsa.ExportPkcs8PrivateKeyPem() -Encoding ascii -NoNewline }
    finally { $rsa.Dispose() }
    Write-Host "Llave RS256 de desarrollo creada en $llaveJwt (no la suba al repositorio)."
}
$env:Jwt__PrivateKeyPath = $llaveJwt
$env:Jwt__Issuer = "hospital-seguridad"
$env:Jwt__Audience = "hospital-api"
$env:Jwt__ExpiresInSeconds = "3600"

if ([int]$usuarios -eq 0) {
    Write-Host "`nLa base no tiene usuarios: se creará el administrador inicial (rol SEG_ADMIN)."
    $nombre = Read-Host "Nombre de usuario [admin.seg]"
    if (-not $nombre) { $nombre = "admin.seg" }
    $uuid = Read-Host "PersonalUuid del trabajador en Trabajo Social (Enter = generar uno para pruebas locales)"
    if (-not $uuid) { $uuid = [guid]::NewGuid().ToString(); Write-Host "PersonalUuid generado: $uuid" }
    do {
        $adminPassword = Read-Host "Contraseña del administrador (mínimo 12 caracteres)" -MaskInput
    } while ($adminPassword.Length -lt 12)
    $env:BootstrapAdmin__NombreUsuario = $nombre
    $env:BootstrapAdmin__PersonalUuid = $uuid
    $env:BootstrapAdmin__Password = $adminPassword
}

try {
    Write-Host "`nAPI en http://localhost:5089  (Ctrl+C para detener)"
    Write-Host "Salud:  http://localhost:5089/api/health"
    Write-Host "Login:  POST http://localhost:5089/api/auth/login"
    Write-Host "JWKS:   http://localhost:5089/.well-known/jwks.json`n"
    dotnet run --project (Join-Path $raiz "src\TAIH.Seguridad.Api\TAIH.Seguridad.Api.csproj") --launch-profile http
}
finally {
    foreach ($v in "ConnectionStrings__Seguridad", "ConnectionStrings__SeguridadLectura", "Jwt__PrivateKeyPath",
                   "BootstrapAdmin__NombreUsuario", "BootstrapAdmin__PersonalUuid", "BootstrapAdmin__Password") {
        Remove-Item "Env:$v" -ErrorAction SilentlyContinue
    }
}
