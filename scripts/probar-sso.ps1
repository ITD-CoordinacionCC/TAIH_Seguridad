#Requires -Version 7
<#
.SYNOPSIS
    Prueba de punta a punta del SSO y de los tokens de servicio de SEG, haciendo el papel de un módulo.

.DESCRIPTION
    1. Genera PKCE (code_verifier y code_challenge S256), state y nonce.
    2. Abre el navegador en /connect/authorize. Si no hay sesión en SEG, aparece la pantalla de login.
    3. Recibe el código en http://localhost:<Puerto>/callback (un pequeño servidor local de este script).
    4. Canjea el código en /connect/token con el secreto y muestra el contenido del access_token y del id_token.
    5. Con -Servicio, pide además un token de servicio (client_credentials).
    6. Con -ProbarCierre, cierra la sesión central y comprueba que se regresa a la URI de cierre.

    Antes, registre la aplicación de prueba (una sola vez):
      .\scripts\registrar-aplicacion.ps1 -ClientId seg-prueba -Nombre "Prueba SSO" -Modulo SEG -Sso -Servicio `
          -UrisRetorno http://localhost:5300/callback -UrisCierreSesion http://localhost:5300/salida `
          -UrlInicio http://localhost:5300/

.EXAMPLE
    .\scripts\probar-sso.ps1 -ClientId seg-prueba -Servicio -ProbarCierre
#>
param(
    [Parameter(Mandatory)][string]$ClientId,
    [string]$Url = "http://localhost:5089",
    # Archivo que dejó registrar-aplicacion.ps1; vacío = secretos\cliente-<ClientId>.txt
    [string]$ArchivoSecreto = "",
    [int]$Puerto = 5300,
    [switch]$Servicio,
    [switch]$ProbarCierre,
    # No abre el navegador; solo imprime la dirección (para abrirla a mano).
    [switch]$SinNavegador,
    [int]$SegundosEspera = 180
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Web
$raiz = Split-Path $PSScriptRoot -Parent
if (-not $ArchivoSecreto) { $ArchivoSecreto = Join-Path $raiz "secretos\cliente-$ClientId.txt" }
if (-not (Test-Path $ArchivoSecreto)) { throw "No existe $ArchivoSecreto. Registre la aplicación con registrar-aplicacion.ps1." }
$secreto = (Get-Content $ArchivoSecreto | Where-Object { $_ -like "client_secret=*" }) -replace "^client_secret=", ""

function ConvertTo-Base64Url([byte[]]$bytes) { [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_") }
function New-Aleatorio { ConvertTo-Base64Url ([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) }
function Read-Jwt([string]$jwt) {
    $parte = $jwt.Split(".")[1].Replace("-", "+").Replace("_", "/")
    $parte += "=" * ((4 - $parte.Length % 4) % 4)
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parte)) | ConvertFrom-Json
}
function Write-Resultado([string]$texto, [bool]$ok) {
    Write-Host ("  [{0}] {1}" -f ($ok ? "OK" : "FALLO"), $texto) -ForegroundColor ($ok ? "Green" : "Red")
    if (-not $ok) { $script:fallos++ }
}
$script:fallos = 0
$basic = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
    "$([Uri]::EscapeDataString($ClientId)):$([Uri]::EscapeDataString($secreto))"))

# Espera una sola petición del navegador en http://localhost:<Puerto>/<ruta> y devuelve su query string.
function Wait-Navegador([string]$destino, [string]$ruta) {
    $listener = [Net.HttpListener]::new()
    $listener.Prefixes.Add("http://localhost:$Puerto/")
    $listener.Start()
    try {
        if ($SinNavegador) { Write-Host "Abra en el navegador:`n  $destino`n" }
        else { Start-Process $destino }
        while ($true) {
            $tarea = $listener.GetContextAsync()
            if (-not $tarea.Wait([TimeSpan]::FromSeconds($SegundosEspera))) { throw "No llegó respuesta del navegador en $SegundosEspera s." }
            $contexto = $tarea.Result
            $html = [Text.Encoding]::UTF8.GetBytes("<!DOCTYPE html><meta charset='utf-8'><title>Prueba SSO</title><h1>Prueba SSO: respuesta recibida</h1><p>Vuelva a la terminal.</p>")
            $contexto.Response.ContentType = "text/html; charset=utf-8"
            $contexto.Response.OutputStream.Write($html, 0, $html.Length)
            $contexto.Response.Close()
            if ($contexto.Request.Url.AbsolutePath -eq $ruta) {
                # Se copia a un hashtable: PowerShell desarmaría la colección al devolverla.
                $query = [Web.HttpUtility]::ParseQueryString($contexto.Request.Url.Query)
                $valores = @{}
                foreach ($clave in $query.AllKeys) { if ($clave) { $valores[$clave] = $query[$clave] } }
                return $valores
            }
        }
    }
    finally { $listener.Stop(); $listener.Close() }
}

# --- 1. Discovery ----------------------------------------------------------------------------------
Write-Host "`n1. Discovery" -ForegroundColor Cyan
$config = Invoke-RestMethod "$Url/.well-known/openid-configuration"
Write-Resultado "issuer = $($config.issuer)" ($config.issuer -eq "hospital-seguridad")
Write-Resultado "PKCE S256 anunciado" ($config.code_challenge_methods_supported -contains "S256")

# --- 2. Authorization Code + PKCE ------------------------------------------------------------------
Write-Host "`n2. Inicio de sesión único (inicie sesión en el navegador si se le pide)" -ForegroundColor Cyan
$verifier = New-Aleatorio
$challenge = ConvertTo-Base64Url ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($verifier)))
$state = New-Aleatorio
$nonce = New-Aleatorio
$retorno = "http://localhost:$Puerto/callback"
$autorizar = "$($config.authorization_endpoint)?client_id=$([Uri]::EscapeDataString($ClientId))&response_type=code" +
    "&redirect_uri=$([Uri]::EscapeDataString($retorno))&scope=openid&state=$state&nonce=$nonce" +
    "&code_challenge=$challenge&code_challenge_method=S256"

$respuesta = Wait-Navegador $autorizar "/callback"
if ($respuesta["error"]) { throw "SEG respondió error=$($respuesta['error']): $($respuesta['error_description'])" }
Write-Resultado "state regresó igual (protección CSRF)" ($respuesta["state"] -eq $state)
Write-Resultado "iss = hospital-seguridad" ($respuesta["iss"] -eq "hospital-seguridad")
$codigo = $respuesta["code"]
Write-Resultado "se recibió un código" ([bool]$codigo)

# --- 3. Canje del código ---------------------------------------------------------------------------
Write-Host "`n3. Canje del código en /connect/token" -ForegroundColor Cyan
$formulario = @{ grant_type = "authorization_code"; code = $codigo; redirect_uri = $retorno; code_verifier = $verifier }
$tokens = Invoke-RestMethod $config.token_endpoint -Method Post -Headers @{ Authorization = $basic } -Body $formulario
$access = Read-Jwt $tokens.access_token
$id = Read-Jwt $tokens.id_token
Write-Host "  access_token:" ($access | ConvertTo-Json -Compress)
Write-Host "  id_token:    " ($id | ConvertTo-Json -Compress)
Write-Resultado "access_token con aud = hospital-api" ($access.aud -eq "hospital-api")
Write-Resultado "id_token con aud = $ClientId" ($id.aud -eq $ClientId)
Write-Resultado "nonce del id_token coincide" ($id.nonce -eq $nonce)

$repetido = Invoke-WebRequest $config.token_endpoint -Method Post -Headers @{ Authorization = $basic } -Body $formulario -SkipHttpErrorCheck
Write-Resultado "el mismo código no sirve dos veces ($($repetido.StatusCode))" ($repetido.StatusCode -eq 400)

$me = Invoke-RestMethod "$Url/api/auth/me" -Headers @{ Authorization = "Bearer $($tokens.access_token)" }
Write-Resultado "el access_token funciona en /api/auth/me (usuario $($me.data.nombreUsuario))" ([bool]$me.data.nombreUsuario)

# --- 4. Token de servicio --------------------------------------------------------------------------
if ($Servicio) {
    Write-Host "`n4. Token de servicio (client_credentials)" -ForegroundColor Cyan
    $servicioToken = Invoke-RestMethod $config.token_endpoint -Method Post -Headers @{ Authorization = $basic } `
        -Body @{ grant_type = "client_credentials" }
    $s = Read-Jwt $servicioToken.access_token
    Write-Host "  token de servicio:" ($s | ConvertTo-Json -Compress)
    Write-Resultado "rol = SERVICIO, sub = $ClientId, sin personalUuid" ($s.rol -eq "SERVICIO" -and $s.sub -eq $ClientId -and -not $s.personalUuid)
    $malo = Invoke-WebRequest $config.token_endpoint -Method Post -Body @{ grant_type = "client_credentials"; client_id = $ClientId; client_secret = "incorrecto" } -SkipHttpErrorCheck
    Write-Resultado "un secreto incorrecto recibe 401 ($($malo.StatusCode))" ($malo.StatusCode -eq 401)
}

# --- 5. Cierre de sesión ---------------------------------------------------------------------------
if ($ProbarCierre) {
    Write-Host "`n5. Cierre de sesión central" -ForegroundColor Cyan
    $salida = "http://localhost:$Puerto/salida"
    $cerrar = "$($config.end_session_endpoint)?client_id=$([Uri]::EscapeDataString($ClientId))&post_logout_redirect_uri=$([Uri]::EscapeDataString($salida))&state=fin"
    $vuelta = Wait-Navegador $cerrar "/salida"
    Write-Resultado "regresó a la URI de cierre registrada" ($vuelta["state"] -eq "fin")
    Write-Host "  Ahora vuelva a ejecutar este script: SEG debe pedir la contraseña otra vez."
}

Write-Host ""
if ($script:fallos -eq 0) { Write-Host "Todo correcto." -ForegroundColor Green }
else { Write-Host "$($script:fallos) comprobación(es) fallaron." -ForegroundColor Red; exit 1 }
