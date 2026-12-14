<#
.SYNOPSIS
    Comprueba en el entorno local que SEG (y, opcionalmente, un módulo) bloquean los ataques previstos:
    inyección SQL, XSS, CSRF, abuso de peticiones/payload y fallas de autenticación/autorización (JWT).

.DESCRIPTION
    Requiere PowerShell 7 y la API de SEG en ejecución (scripts\ejecutar-api-local.ps1).
    No crea usuarios, roles ni aplicaciones. Lo único que deja en la base son registros de bitácora
    y una sesión central que se cierra al terminar.

    - Pide la contraseña del administrador (SEG_ADMIN) y nunca la muestra ni la guarda.
    - Si existe secretos\cliente-<ClientIdServicio>.txt, también prueba el token de servicio.
    - Si existe la llave de desarrollo (secretos\jwt-dev-privada.pem), firma con ella un token VENCIDO
      para comprobar que la expiración se valida. Nunca firma tokens vigentes.
    - La prueba de límite de login va al final: deja la IP sin intentos de login durante 1 minuto.
      Usa un usuario inexistente, así que no bloquea ninguna cuenta.

.EXAMPLE
    .\scripts\probar-ataques-local.ps1

.EXAMPLE
    # SEG y Quirófano (API en http://localhost:5107)
    .\scripts\probar-ataques-local.ps1 -UrlModulo http://localhost:5107 `
        -RutaPersona /api/interna/bitacora `
        -RutaServicio "/api/externa/v1/bitacora-accesos?desde=2026-01-01T00:00:00&hasta=2026-12-31T23:59:59" `
        -RutaInyeccion "/api/externa/v1/bitacora-accesos?desde=%27%20OR%20%271%27%3D%271&hasta=2026-12-31T23:59:59"
#>
param(
    [string]$UrlSeg = "http://localhost:5089",
    [string]$Usuario = "admin.seg",
    [securestring]$Password,
    [string]$ClientIdServicio = "seg-prueba",
    [string]$LlaveDesarrollo = "",
    # Módulo opcional
    [string]$UrlModulo = "",
    # Ruta del módulo que exige un rol de persona del propio módulo (un SEG_ADMIN debe recibir 403).
    [string]$RutaPersona = "",
    # Ruta del módulo que acepta el token de servicio de SEG (200 esperado). Vacía = no se prueba.
    [string]$RutaServicio = "",
    # Ruta del módulo, con token de servicio, que lleva una inyección SQL en un parámetro (400 esperado).
    [string]$RutaInyeccion = "",
    # Peticiones de la ráfaga contra el módulo (debe superar su límite por usuario).
    [int]$RafagaModulo = 120,
    [switch]$SinRafagaLogin
)

$ErrorActionPreference = "Stop"
$raiz = Split-Path $PSScriptRoot -Parent
$UrlSeg = $UrlSeg.TrimEnd("/")
$UrlModulo = $UrlModulo.TrimEnd("/")
if (-not $LlaveDesarrollo) { $LlaveDesarrollo = Join-Path $raiz "secretos\jwt-dev-privada.pem" }
$script:resultados = [Collections.Generic.List[object]]::new()

function Add-Resultado([string]$categoria, [string]$prueba, [string]$esperado, [string]$obtenido, [string]$estado) {
    $script:resultados.Add([pscustomobject]@{ Categoria = $categoria; Prueba = $prueba; Esperado = $esperado; Obtenido = $obtenido; Estado = $estado })
    $color = @{ OK = "Green"; FALLO = "Red"; AVISO = "Yellow"; OMITIDA = "DarkGray" }[$estado]
    Write-Host ("  [{0,-7}] {1,-6} {2} (esperado {3}, obtenido {4})" -f $estado, $categoria, $prueba, $esperado, $obtenido) -ForegroundColor $color
}
function Test-Codigo([string]$categoria, [string]$prueba, [int[]]$esperados, $respuesta) {
    $codigo = [int]$respuesta.StatusCode
    Add-Resultado $categoria $prueba ($esperados -join "/") $codigo ($codigo -in $esperados ? "OK" : "FALLO")
}
function Invoke-Http([string]$metodo, [string]$url, [hashtable]$cabeceras = @{}, $cuerpo = $null, [string]$tipo = "application/json") {
    $parametros = @{ Method = $metodo; Uri = $url; Headers = $cabeceras; SkipHttpErrorCheck = $true; TimeoutSec = 30 }
    if ($null -ne $cuerpo) { $parametros.Body = $cuerpo; $parametros.ContentType = $tipo }
    $respuesta = Invoke-WebRequest @parametros
    # El login admite 10 POST por minuto por IP: si una corrida anterior los gastó, se espera y se repite una vez.
    # La prueba de fuerza bruta del final desactiva esta espera, porque ahí el 429 es lo esperado.
    if ($script:esperarLimite -and [int]$respuesta.StatusCode -eq 429) {
        $segundos = 0
        if (-not [int]::TryParse((Get-Cabecera $respuesta "Retry-After"), [ref]$segundos) -or $segundos -le 0) { $segundos = 60 }
        Write-Host "  (límite de peticiones de una corrida anterior: se espera $segundos s)" -ForegroundColor DarkGray
        Start-Sleep -Seconds ([Math]::Max(1, $segundos))
        $respuesta = Invoke-WebRequest @parametros
    }
    $respuesta
}
$script:esperarLimite = $true
function Get-Cabecera($respuesta, [string]$nombre) { ($respuesta.Headers[$nombre] | Select-Object -First 1) ?? "" }

function ConvertTo-B64Url([byte[]]$bytes) { [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_") }
function ConvertFrom-B64Url([string]$texto) {
    $t = $texto.Replace("-", "+").Replace("_", "/"); $t += "=" * ((4 - $t.Length % 4) % 4)
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($t))
}
function New-JwtRs256([hashtable]$encabezado, [hashtable]$carga, [Security.Cryptography.RSA]$rsa) {
    $parte = (ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes(($encabezado | ConvertTo-Json -Compress)))) + "." +
             (ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes(($carga | ConvertTo-Json -Compress))))
    $firma = $rsa.SignData([Text.Encoding]::ASCII.GetBytes($parte), [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    "$parte.$(ConvertTo-B64Url $firma)"
}

# Tokens manipulados a partir de uno real: misma carga, pero sin firma, alterado, con otra llave o vencido.
function Get-TokensAtaque([string]$tokenReal) {
    $partes = $tokenReal.Split(".")
    $encabezado = ConvertFrom-B64Url $partes[0] | ConvertFrom-Json -AsHashtable
    $carga = ConvertFrom-B64Url $partes[1] | ConvertFrom-Json -AsHashtable
    $ahora = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $tokens = [ordered]@{}

    $tokens["basura"] = "esto.no.es-un-jwt"
    $none = @{ alg = "none"; typ = "JWT" }
    $tokens["alg=none sin firma"] = (ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes(($none | ConvertTo-Json -Compress)))) + "." + $partes[1] + "."

    $alterada = $carga.Clone(); $alterada["rol"] = @("SEG_ADMIN", "QX_JEFE_QUIROFANO", "ALM_SUPERVISOR_ALMACEN")
    $tokens["carga alterada (roles agregados)"] = $partes[0] + "." + (ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes(($alterada | ConvertTo-Json -Compress)))) + "." + $partes[2]

    $otra = [Security.Cryptography.RSA]::Create(2048)
    try { $tokens["firmado con otra llave RSA"] = New-JwtRs256 $encabezado $carga $otra } finally { $otra.Dispose() }

    $hs = $encabezado.Clone(); $hs["alg"] = "HS256"
    $hmac = [Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes("llave-adivinada-por-el-atacante-32bytes!"))
    try {
        $parte = (ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes(($hs | ConvertTo-Json -Compress)))) + "." + $partes[1]
        $tokens["HS256 con llave compartida"] = "$parte.$(ConvertTo-B64Url $hmac.ComputeHash([Text.Encoding]::ASCII.GetBytes($parte)))"
    } finally { $hmac.Dispose() }

    $emisor = $carga.Clone(); $emisor["iss"] = "hospital-quirofano"
    $otraEmisor = [Security.Cryptography.RSA]::Create(2048)
    try { $tokens["otro emisor (hospital-quirofano)"] = New-JwtRs256 $encabezado $emisor $otraEmisor } finally { $otraEmisor.Dispose() }

    if (Test-Path $LlaveDesarrollo) {
        $vencida = $carga.Clone(); $vencida["nbf"] = $ahora - 7200; $vencida["iat"] = $ahora - 7200; $vencida["exp"] = $ahora - 600
        $dev = [Security.Cryptography.RSA]::Create()
        try {
            $dev.ImportFromPem((Get-Content $LlaveDesarrollo -Raw))
            $tokens["vencido hace 10 min (firma válida)"] = New-JwtRs256 $encabezado $vencida $dev
            $audiencia = $carga.Clone(); $audiencia["aud"] = "otra-api"
            $tokens["otra audiencia (firma válida)"] = New-JwtRs256 $encabezado $audiencia $dev
        } finally { $dev.Dispose() }
    }
    $tokens
}

if (-not $Password) { $Password = Read-Host "Contraseña de $Usuario en SEG" -AsSecureString }
$credencial = [Net.NetworkCredential]::new("", $Password).Password

Write-Host "`n== SEG ($UrlSeg)" -ForegroundColor Cyan
try { $salud = Invoke-Http GET "$UrlSeg/api/health" } catch { throw "SEG no responde en $UrlSeg. Inicie scripts\ejecutar-api-local.ps1." }

# --- Autenticación válida (control) ---
$login = Invoke-Http POST "$UrlSeg/api/auth/login" -cuerpo (@{ nombreUsuario = $Usuario; password = $credencial } | ConvertTo-Json)
if ([int]$login.StatusCode -ne 200) { throw "No se pudo iniciar sesión como $Usuario (HTTP $([int]$login.StatusCode))." }
$tokenAdmin = ($login.Content | ConvertFrom-Json).data.attributes.accessToken
$authAdmin = @{ Authorization = "Bearer $tokenAdmin" }
Add-Resultado "JWT" "login válido de SEG_ADMIN" 200 200 "OK"

$tokenServicio = $null
$archivoCliente = Join-Path $raiz "secretos\cliente-$ClientIdServicio.txt"
if (Test-Path $archivoCliente) {
    $secreto = (Get-Content $archivoCliente | Where-Object { $_ -like "client_secret=*" }) -replace "^client_secret=", ""
    $basic = "Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
        "$([Uri]::EscapeDataString($ClientIdServicio)):$([Uri]::EscapeDataString($secreto))"))
    $r = Invoke-Http POST "$UrlSeg/connect/token" @{ Authorization = $basic } "grant_type=client_credentials" "application/x-www-form-urlencoded"
    if ([int]$r.StatusCode -eq 200) { $tokenServicio = ($r.Content | ConvertFrom-Json).access_token }
    Test-Codigo "JWT" "token de servicio (client_credentials)" 200 $r
    $r = Invoke-Http POST "$UrlSeg/connect/token" @{ Authorization = ("Basic " + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${ClientIdServicio}:secreto-incorrecto"))) } "grant_type=client_credentials" "application/x-www-form-urlencoded"
    Test-Codigo "JWT" "token de servicio con secreto incorrecto" 401 $r
    Remove-Variable secreto, basic
} else {
    Add-Resultado "JWT" "token de servicio" "-" "sin $archivoCliente" "OMITIDA"
}

# --- Cabeceras (XSS, clickjacking, sniffing) ---
$csp = Get-Cabecera $salud "Content-Security-Policy"
Add-Resultado "XSS" "API: CSP default-src 'none'" "presente" ($csp ? "presente" : "ausente") ($csp -like "*default-src 'none'*" ? "OK" : "FALLO")
Add-Resultado "XSS" "API: X-Content-Type-Options nosniff" "nosniff" (Get-Cabecera $salud "X-Content-Type-Options") ((Get-Cabecera $salud "X-Content-Type-Options") -eq "nosniff" ? "OK" : "FALLO")
Add-Resultado "XSS" "API: X-Frame-Options DENY" "DENY" (Get-Cabecera $salud "X-Frame-Options") ((Get-Cabecera $salud "X-Frame-Options") -eq "DENY" ? "OK" : "FALLO")
Add-Resultado "XSS" "API: sin cabecera Server" "ausente" ((Get-Cabecera $salud "Server") ? "presente" : "ausente") ((Get-Cabecera $salud "Server") ? "FALLO" : "OK")
$pagina = Invoke-Http GET "$UrlSeg/"
$cspPagina = Get-Cabecera $pagina "Content-Security-Policy"
$cspSegura = $cspPagina -like "*script-src 'self'*" -and $cspPagina -notlike "*unsafe-inline*" -and $cspPagina -notlike "*unsafe-eval*"
Add-Resultado "XSS" "login: CSP sin scripts en línea ni eval" "script-src 'self'" ($cspSegura ? "script-src 'self'" : "débil o ausente") ($cspSegura ? "OK" : "FALLO")

$xss = "<script>alert('xss')</script>"
$r = Invoke-Http POST "$UrlSeg/api/auth/login" -cuerpo (@{ nombreUsuario = $xss; password = $xss } | ConvertTo-Json)
$reflejado = $r.Content -like "*<script>*"
# 400: el formato del usuario (letras, números y . _ @ -) se valida antes de llegar a la base.
Add-Resultado "XSS" "login con <script> en el usuario no se refleja" "400/401 sin reflejo" "$([int]$r.StatusCode) $($reflejado ? 'reflejado' : 'sin reflejo')" (([int]$r.StatusCode -in 400, 401 -and -not $reflejado) ? "OK" : "FALLO")

# --- Inyección SQL ---
$r = Invoke-Http POST "$UrlSeg/api/auth/login" -cuerpo (@{ nombreUsuario = "admin.seg' OR '1'='1' --"; password = "' OR 1=1; DROP TABLE seguridad.usuario; --" } | ConvertTo-Json)
Test-Codigo "SQLi" "login con ' OR '1'='1 y DROP TABLE en el usuario" 400, 401 $r
$r = Invoke-Http POST "$UrlSeg/api/auth/login" -cuerpo (@{ nombreUsuario = "no.existe.sqli"; password = "' OR '1'='1' --" } | ConvertTo-Json)
Test-Codigo "SQLi" "login con ' OR '1'='1 en la contraseña" 401 $r
$r = Invoke-Http GET "$UrlSeg/api/bitacora?accion=LOGIN%27%20OR%20%271%27%3D%271" $authAdmin
Test-Codigo "SQLi" "bitácora: accion=LOGIN' OR '1'='1" 400 $r
$r = Invoke-Http GET "$UrlSeg/api/bitacora?usuarioId=1%20OR%201%3D1" $authAdmin
Test-Codigo "SQLi" "bitácora: usuarioId=1 OR 1=1 (no es UUID)" 400 $r
$r = Invoke-Http GET "$UrlSeg/api/bitacora?modulo=SEG%27%3B%20DELETE%20FROM%20seguridad.bitacora_actividad%3B--" $authAdmin
Test-Codigo "SQLi" "bitácora: modulo=SEG'; DELETE FROM ... (validación)" 400 $r
# actor es texto libre: llega a la base como parámetro. Si la inyección funcionara, devolvería todas las filas.
$r = Invoke-Http GET "$UrlSeg/api/bitacora?actor=x%27%20OR%20%271%27%3D%271&tamanoPagina=1" $authAdmin
$total = [int]$r.StatusCode -eq 200 ? ($r.Content | ConvertFrom-Json).meta.total : -1
Add-Resultado "SQLi" "bitácora: actor=x' OR '1'='1 no devuelve filas" "200, total 0" "$([int]$r.StatusCode), total $total" (([int]$r.StatusCode -eq 200 -and $total -eq 0) ? "OK" : "FALLO")
$r = Invoke-Http GET "$UrlSeg/api/bitacora?tamanoPagina=1" $authAdmin
$total = [int]$r.StatusCode -eq 200 ? ($r.Content | ConvertFrom-Json).meta.total : -1
Add-Resultado "SQLi" "la bitácora sigue intacta después de los intentos" "200, total > 0" "$([int]$r.StatusCode), total $total" (([int]$r.StatusCode -eq 200 -and $total -gt 0) ? "OK" : "FALLO")

# --- CSRF ---
$r = Invoke-Http POST "$UrlSeg/api/auth/sesion" @{ Origin = "http://sitio-malicioso.example" } "nombreUsuario=$Usuario&password=x" "application/x-www-form-urlencoded"
Test-Codigo "CSRF" "formulario de otro sitio contra /api/auth/sesion" 415 $r
$r = Invoke-Http OPTIONS "$UrlSeg/api/auth/sesion" @{ Origin = "http://sitio-malicioso.example"; "Access-Control-Request-Method" = "POST"; "Access-Control-Request-Headers" = "content-type" }
$acao = Get-Cabecera $r "Access-Control-Allow-Origin"
Add-Resultado "CSRF" "CORS: otro origen no recibe Allow-Origin en /api/auth" "sin Allow-Origin" ($acao ? $acao : "sin Allow-Origin") ($acao ? "FALLO" : "OK")
$r = Invoke-Http OPTIONS "$UrlSeg/connect/token" @{ Origin = "http://sitio-malicioso.example"; "Access-Control-Request-Method" = "POST" }
$acao = Get-Cabecera $r "Access-Control-Allow-Origin"
Add-Resultado "CSRF" "CORS: origen no registrado en /connect/token" "sin Allow-Origin" ($acao ? $acao : "sin Allow-Origin") ($acao ? "FALLO" : "OK")
$sesion = $null
foreach ($intento in 1..2) {
    $r = Invoke-WebRequest -Method POST -Uri "$UrlSeg/api/auth/sesion" -ContentType "application/json" -SkipHttpErrorCheck `
        -Body (@{ nombreUsuario = $Usuario; password = $credencial } | ConvertTo-Json) -SessionVariable sesion
    if ([int]$r.StatusCode -ne 429 -or $intento -eq 2) { break }
    Write-Host "  (límite de peticiones de una corrida anterior: se espera 60 s)" -ForegroundColor DarkGray
    Start-Sleep -Seconds 60
}
$cookie = ($r.Headers["Set-Cookie"] | Where-Object { $_ -like "taih_seg_sesion=*" } | Select-Object -First 1) ?? ""
$cookieOk = $cookie -match "(?i)httponly" -and $cookie -match "(?i)samesite=lax"
Add-Resultado "CSRF" "cookie de sesión central HttpOnly y SameSite=Lax" "HttpOnly; SameSite=Lax" ($cookie ? (($cookie -split ";" | Select-Object -Skip 1 | ForEach-Object Trim) -join "; ") : "sin cookie") ($cookieOk ? "OK" : "FALLO")
if ($cookie) {
    $r = Invoke-Http GET "$UrlSeg/api/auth/me" @{ Cookie = ($cookie -split ";")[0] }
    Test-Codigo "CSRF" "la cookie sola no autoriza la API (exige Bearer)" 401 $r
} else {
    Add-Resultado "CSRF" "la cookie sola no autoriza la API" "-" "sin cookie (HTTP $([int]$r.StatusCode))" "OMITIDA"
}
if ($sesion) { Invoke-WebRequest -Method POST -Uri "$UrlSeg/api/auth/cerrar-sesion" -WebSession $sesion -SkipHttpErrorCheck | Out-Null }

# --- JWT / autorización ---
$r = Invoke-Http GET "$UrlSeg/api/auth/me"
Test-Codigo "JWT" "sin token" 401 $r
$ataques = Get-TokensAtaque $tokenAdmin
foreach ($caso in $ataques.Keys) {
    $r = Invoke-Http GET "$UrlSeg/api/auth/me" @{ Authorization = "Bearer $($ataques[$caso])" }
    Test-Codigo "JWT" "token $caso" 401 $r
}
$r = Invoke-Http GET "$UrlSeg/api/auth/me" $authAdmin
Test-Codigo "JWT" "token válido (control)" 200 $r
if ($tokenServicio) {
    $r = Invoke-Http GET "$UrlSeg/api/bitacora" @{ Authorization = "Bearer $tokenServicio" }
    Test-Codigo "AUTHZ" "token de servicio sin SEG_ADMIN en /api/bitacora" 403 $r
    $r = Invoke-Http GET "$UrlSeg/api/usuarios" @{ Authorization = "Bearer $tokenServicio" }
    Test-Codigo "AUTHZ" "token de servicio en /api/usuarios" 403 $r
}

# --- Tamaño de petición ---
$grande = @{ nombreUsuario = "x"; password = ("A" * (300 * 1024)) } | ConvertTo-Json
$r = Invoke-Http POST "$UrlSeg/api/auth/login" -cuerpo $grande
Test-Codigo "DoS" "cuerpo de 300 KB (límite 256 KB)" 413 $r

# --- Módulo ---
if ($UrlModulo) {
    Write-Host "`n== Módulo ($UrlModulo)" -ForegroundColor Cyan
    if ($RutaPersona) {
        $url = "$UrlModulo$RutaPersona"
        $r = Invoke-Http GET $url
        Test-Codigo "JWT" "módulo: sin token" 401 $r
        foreach ($caso in $ataques.Keys) {
            $r = Invoke-Http GET $url @{ Authorization = "Bearer $($ataques[$caso])" }
            Test-Codigo "JWT" "módulo: token $caso" 401 $r
        }
        $r = Invoke-Http GET $url $authAdmin
        Test-Codigo "AUTHZ" "módulo: SEG_ADMIN sin rol del módulo (acceso entre módulos)" 403 $r
        if ($tokenServicio) {
            $r = Invoke-Http GET $url @{ Authorization = "Bearer $tokenServicio" }
            Test-Codigo "AUTHZ" "módulo: token de servicio en ruta de personas" 403 $r
        }
        foreach ($c in "X-Content-Type-Options", "Content-Security-Policy", "X-Frame-Options") {
            Add-Resultado "XSS" "módulo: cabecera $c" "presente" ((Get-Cabecera $r $c) ? "presente" : "ausente") ((Get-Cabecera $r $c) ? "OK" : "AVISO")
        }
        Add-Resultado "XSS" "módulo: sin cabecera Server" "ausente" ((Get-Cabecera $r "Server") ? (Get-Cabecera $r "Server") : "ausente") ((Get-Cabecera $r "Server") ? "AVISO" : "OK")
    }
    if ($tokenServicio -and $RutaServicio) {
        $authServicio = @{ Authorization = "Bearer $tokenServicio" }
        $r = Invoke-Http GET "$UrlModulo$RutaServicio" $authServicio
        Test-Codigo "AUTHZ" "módulo: token de servicio de SEG en su ruta (control)" 200 $r
        if ($RutaInyeccion) {
            $r = Invoke-Http GET "$UrlModulo$RutaInyeccion" $authServicio
            Test-Codigo "SQLi" "módulo: inyección en parámetro" 400 $r
            $r = Invoke-Http GET "$UrlModulo$RutaServicio" $authServicio
            Test-Codigo "SQLi" "módulo: sigue respondiendo después del intento" 200 $r
        }
        $script:esperarLimite = $false
        $codigos = for ($i = 1; $i -le $RafagaModulo; $i++) { [int](Invoke-Http GET "$UrlModulo$RutaServicio" $authServicio).StatusCode }
        $script:esperarLimite = $true
        $primer429 = [array]::IndexOf([int[]]$codigos, 429)
        Add-Resultado "DoS" "módulo: ráfaga de $RafagaModulo peticiones del mismo usuario" 429 ($primer429 -ge 0 ? "429 en la petición $($primer429 + 1)" : "sin 429") ($primer429 -ge 0 ? "OK" : "FALLO")
    }
}

# --- Fuerza bruta (al final: deja la IP sin intentos de login durante un minuto) ---
$script:esperarLimite = $false
if (-not $SinRafagaLogin) {
    $inexistente = "no.existe." + [guid]::NewGuid().ToString("N").Substring(0, 8)
    $codigos = for ($i = 1; $i -le 15; $i++) {
        $r = Invoke-Http POST "$UrlSeg/api/auth/login" -cuerpo (@{ nombreUsuario = $inexistente; password = "incorrecta" } | ConvertTo-Json)
        if ([int]$r.StatusCode -eq 429) { $retry = Get-Cabecera $r "Retry-After" }
        [int]$r.StatusCode
    }
    $primer429 = [array]::IndexOf([int[]]$codigos, 429)
    Add-Resultado "DoS" "15 logins seguidos desde la misma IP" "429 + Retry-After" ($primer429 -ge 0 ? "429 en el intento $($primer429 + 1), Retry-After $retry" : "sin 429") (($primer429 -ge 0 -and $retry) ? "OK" : "FALLO")
}

$credencial = $null
$fallos = @($script:resultados | Where-Object Estado -eq "FALLO").Count
$avisos = @($script:resultados | Where-Object Estado -eq "AVISO").Count
$ok = @($script:resultados | Where-Object Estado -eq "OK").Count
Write-Host ("`nResumen: {0} OK, {1} FALLO, {2} AVISO, {3} omitidas." -f $ok, $fallos, $avisos, @($script:resultados | Where-Object Estado -eq "OMITIDA").Count) -ForegroundColor ($fallos ? "Red" : "Green")
if ($fallos) { exit 1 }
