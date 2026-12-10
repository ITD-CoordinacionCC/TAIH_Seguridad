# Ejecuta la API contra el PostgreSQL instalado en Windows (sin Docker).
# Pide la contraseña de la base; si la tabla usuario está vacía, pide los datos del administrador inicial.
param(
    [string]$Servidor = "localhost",
    [int]$Puerto = 5432,
    [string]$Usuario = "postgres",
    [string]$Base = "hospital_seguridad",
    # Cadena opcional de una réplica de solo lectura; vacía = las consultas usan la primaria.
    [string]$ConexionReplica = "",
    # Publica la API en la red local (equipos de los otros módulos) en lugar de solo en este equipo.
    [switch]$Red,
    # IP de este equipo en la red; vacía = se detecta la de la red activa.
    [string]$IpRed = "",
    # Redes que pueden llamar a la API (CIDR); vacía = la subred detectada de este equipo.
    [string[]]$RedesPermitidas = @(),
    [int]$PuertoApi = 5089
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

$argumentos = @()
$urlBase = "http://localhost:$PuertoApi"
if ($Red) {
    if (-not $IpRed) {
        # IPv4 de la interfaz activa con puerta de enlace (la red del hospital o del laboratorio).
        $interfaz = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } |
            Select-Object -First 1
        if (-not $interfaz) { throw "No se detectó una red activa. Indique la IP con -IpRed 192.168.x.x" }
        $IpRed = $interfaz.IPv4Address[0].IPAddress
    }
    if ($RedesPermitidas.Count -eq 0) {
        # Subred de este equipo, por ejemplo 192.168.1.0/24.
        $prefijo = (Get-NetIPAddress -AddressFamily IPv4 -IPAddress $IpRed).PrefixLength
        $b = [Net.IPAddress]::Parse($IpRed).GetAddressBytes()
        $numero = ([uint64]$b[0] -shl 24) -bor ([uint64]$b[1] -shl 16) -bor ([uint64]$b[2] -shl 8) -bor [uint64]$b[3]
        $mascara = ([uint64]4294967295 -shl (32 - $prefijo)) -band [uint64]4294967295
        $numeroRed = $numero -band $mascara
        $RedesPermitidas = @("{0}.{1}.{2}.{3}/{4}" -f (($numeroRed -shr 24) -band 255), (($numeroRed -shr 16) -band 255),
            (($numeroRed -shr 8) -band 255), ($numeroRed -band 255), $prefijo)
    }
    $urlBase = "http://${IpRed}:$PuertoApi"
    # Escucha en todas las interfaces; el filtro de red de la API responde 403 a las redes no permitidas.
    $argumentos = @("--", "--urls", "http://0.0.0.0:$PuertoApi")
    $env:Jwt__UrlPublica = $urlBase
    for ($i = 0; $i -lt $RedesPermitidas.Count; $i++) {
        Set-Item "Env:Seguridad__Proteccion__RedesPermitidas__$i" $RedesPermitidas[$i]
    }

    if (-not (Get-NetFirewallRule -DisplayName "TAIH Seguridad API" -ErrorAction SilentlyContinue)) {
        Write-Warning "El firewall de Windows bloqueará a los otros equipos. Ejecute UNA vez en PowerShell como administrador:"
        Write-Host "  New-NetFirewallRule -DisplayName `"TAIH Seguridad API`" -Direction Inbound -Protocol TCP -LocalPort $PuertoApi -Action Allow -Profile Private" -ForegroundColor Yellow
        Write-Host "  (y revise que la red esté como `"Privada`" en Configuración > Red e Internet)`n"
    }
    Write-Host "Modo RED. Redes permitidas: $($RedesPermitidas -join ', ')"
    Write-Host "HTTP sin cifrar: solo para la red de pruebas. En producción va detrás de un proxy con HTTPS (ver README)."
}

try {
    Write-Host "`nAPI en $urlBase  (Ctrl+C para detener)"
    Write-Host "Salud:     $urlBase/api/health"
    Write-Host "Login:     $urlBase/   (pantalla)   POST $urlBase/api/auth/login"
    Write-Host "Discovery: $urlBase/.well-known/openid-configuration"
    Write-Host "JWKS:      $urlBase/.well-known/jwks.json`n"
    dotnet run --project (Join-Path $raiz "src\TAIH.Seguridad.Api\TAIH.Seguridad.Api.csproj") --launch-profile http @argumentos
}
finally {
    Get-ChildItem Env: | Where-Object Name -like "Seguridad__Proteccion__RedesPermitidas__*" |
        ForEach-Object { Remove-Item "Env:$($_.Name)" }
    foreach ($v in "ConnectionStrings__Seguridad", "ConnectionStrings__SeguridadLectura", "Jwt__PrivateKeyPath", "Jwt__UrlPublica",
                   "BootstrapAdmin__NombreUsuario", "BootstrapAdmin__PersonalUuid", "BootstrapAdmin__Password") {
        Remove-Item "Env:$v" -ErrorAction SilentlyContinue
    }
}
