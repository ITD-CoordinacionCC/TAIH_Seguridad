#Requires -Version 7
<#
.SYNOPSIS
    Registra en SEG la aplicación de un módulo (cliente del SSO y/o de tokens de servicio), o rota su secreto.

.DESCRIPTION
    Inicia sesión con un usuario SEG_ADMIN y llama a POST /api/aplicaciones.
    Tipos:
      - CONFIDENCIAL: backend del módulo. Recibe un client_secret (se muestra UNA sola vez).
        Puede usar SSO (-Sso) y tokens de servicio (-Servicio).
      - PUBLICA: frontend sin backend (SPA). Sin secreto; solo SSO con PKCE.
    El secreto se guarda en un archivo de secretos\ (ignorado por git) para entregarlo por enlace de un solo uso;
    nunca por chat ni correo.

.EXAMPLE
    # Backend de Farmacia: SSO + llamadas a otros módulos
    .\scripts\registrar-aplicacion.ps1 -ClientId far-backend -Nombre "Farmacia" -Modulo FAR -Tipo CONFIDENCIAL `
        -Sso -Servicio -UrisRetorno http://192.168.1.80:5000/signin-oidc `
        -UrisCierreSesion http://192.168.1.80:5000/ -UrlInicio http://192.168.1.80:5000/

.EXAMPLE
    # Solo tokens de servicio (un proceso sin pantalla)
    .\scripts\registrar-aplicacion.ps1 -ClientId alm-sincronizador -Nombre "Sincronizador de almacén" -Modulo ALM -Servicio

.EXAMPLE
    # Rotar el secreto (el anterior deja de funcionar de inmediato)
    .\scripts\registrar-aplicacion.ps1 -ClientId far-backend -RotarSecreto
#>
param(
    [Parameter(Mandatory)][string]$ClientId,
    [string]$Nombre,
    [string]$Modulo,
    [ValidateSet("CONFIDENCIAL", "PUBLICA")][string]$Tipo = "CONFIDENCIAL",
    [switch]$Sso,
    [switch]$Servicio,
    [string[]]$UrisRetorno = @(),
    [string[]]$UrisCierreSesion = @(),
    [string]$UrlInicio,
    [switch]$RotarSecreto,
    [string]$Url = "http://localhost:5089",
    [string]$Usuario = "admin.seg",
    [securestring]$Password
)

$ErrorActionPreference = "Stop"
$raiz = Split-Path $PSScriptRoot -Parent

if (-not $Password) { $Password = Read-Host "Contraseña de $Usuario (rol SEG_ADMIN)" -AsSecureString }
$cuerpoLogin = @{ nombreUsuario = $Usuario; password = (ConvertFrom-SecureString $Password -AsPlainText) } | ConvertTo-Json
$login = Invoke-WebRequest "$Url/api/auth/login" -Method Post -ContentType "application/json" -Body $cuerpoLogin -SkipHttpErrorCheck
if ($login.StatusCode -ne 200) { throw "No se pudo iniciar sesión ($($login.StatusCode)): $($login.Content)" }
$cabeceras = @{ Authorization = "Bearer $(($login.Content | ConvertFrom-Json).data.attributes.accessToken)" }

if ($RotarSecreto) {
    $respuesta = Invoke-WebRequest "$Url/api/aplicaciones/$ClientId/secreto" -Method Post -Headers $cabeceras -SkipHttpErrorCheck
}
else {
    if (-not $Nombre -or -not $Modulo) { throw "Indique -Nombre y -Modulo." }
    if (-not $Sso -and -not $Servicio) { throw "Indique -Sso, -Servicio o ambos." }
    $cuerpo = @{
        clientId                 = $ClientId
        nombre                   = $Nombre
        modulo                   = $Modulo.ToUpperInvariant()
        tipo                     = $Tipo
        permiteClientCredentials = [bool]$Servicio
        permiteAuthorizationCode = [bool]$Sso
        urisRetorno              = @($UrisRetorno)
        urisCierreSesion         = @($UrisCierreSesion)
        urlInicio                = if ($UrlInicio) { $UrlInicio } else { $null }
    } | ConvertTo-Json
    $respuesta = Invoke-WebRequest "$Url/api/aplicaciones" -Method Post -Headers $cabeceras `
        -ContentType "application/json" -Body $cuerpo -SkipHttpErrorCheck
}

if ($respuesta.StatusCode -notin 200, 201) {
    $errores = try { ($respuesta.Content | ConvertFrom-Json).errors | ForEach-Object { "$($_.code): $($_.detail)" } } catch { $respuesta.Content }
    throw "SEG respondió $($respuesta.StatusCode). $($errores -join ' | ')"
}

$datos = ($respuesta.Content | ConvertFrom-Json).data
Write-Host "Aplicación $($datos.clientId) lista." -ForegroundColor Green
if ($datos.clientSecret) {
    $carpeta = Join-Path $raiz "secretos"
    New-Item -ItemType Directory -Force $carpeta | Out-Null
    $archivo = Join-Path $carpeta "cliente-$($datos.clientId).txt"
    Set-Content $archivo "client_id=$($datos.clientId)`nclient_secret=$($datos.clientSecret)" -Encoding utf8 -NoNewline
    Write-Host "El client_secret se guardó en $archivo (SEG no lo puede volver a mostrar)."
    Write-Host "Entréguelo al módulo por enlace de un solo uso y después borre el archivo." -ForegroundColor Yellow
}
