#Requires -Version 7
<#
.SYNOPSIS
    Da de alta en SEG el catálogo de roles acordado con los módulos (docs/INTEGRACION_SEGURIDAD.md, sección 7).

.DESCRIPTION
    Inicia sesión con un usuario SEG_ADMIN y crea cada rol con POST /api/roles.
    Se puede ejecutar las veces que haga falta: los roles que ya existen se reportan y se saltan.
    No modifica ni borra roles existentes.

.EXAMPLE
    .\scripts\crear-roles.ps1
    .\scripts\crear-roles.ps1 -Url http://192.168.1.50:5089 -Usuario admin.seg
#>
param(
    [string]$Url = "http://localhost:5089",
    [string]$Usuario = "admin.seg",
    [securestring]$Password
)

$ErrorActionPreference = "Stop"

# Catálogo v1.2: 40 roles en 11 módulos. Identificador = MODULO_CODIGO, sin acentos.
$catalogo = [ordered]@{
    SEG = @{ ADMIN = "Administrador de Seguridad Informática" }
    TS  = [ordered]@{ TRABAJADOR_SOCIAL = "Trabajador social"; ADMIN = "Administrador de Trabajo Social" }
    EXP = [ordered]@{
        REGISTRO = "Registro"; MEDICO = "Médico"; ENFERMERIA = "Enfermería"
        RESPONSABLE = "Responsable del expediente"; ADMIN = "Administrador de Expediente Clínico"
    }
    ALM = [ordered]@{
        ALMACENISTA = "Almacenista"; SUPERVISOR_ALMACEN = "Supervisor de almacén"
        RESPONSABLE_INVENTARIO = "Responsable de inventario"; CALIDAD = "Calidad"
        RESPONSABLE_DISPOSICION = "Responsable de disposición"
    }
    QX  = [ordered]@{
        JEFE = "Jefe de quirófano"; CIRUJANO = "Cirujano"; ANESTESIOLOGO = "Anestesiólogo"
        ENFERMERIA = "Enfermería quirúrgica"; APOYO = "Personal de apoyo"; LIMPIEZA = "Limpieza"
    }
    FAR = [ordered]@{
        FARMACEUTICO = "Farmacéutico"; AUXILIAR_FARMACIA = "Auxiliar de farmacia"
        SUPERVISOR_FARMACIA = "Supervisor de farmacia"; RESPONSABLE_SANITARIO = "Responsable sanitario"
    }
    URG = [ordered]@{ RECEPCIONISTA = "Recepcionista"; ENFERMERO = "Enfermero"; MEDICO = "Médico"; ADMIN = "Administrador de Urgencias" }
    BS  = [ordered]@{ MEDICO = "Médico"; ADMIN = "Administrador de Banco de Sangre"; PERSONAL_BANCO = "Personal del banco de sangre" }
    CE  = [ordered]@{ RECEPCION = "Recepción"; MEDICO = "Médico"; ADMIN = "Administrador de Consulta Externa" }
    IMG = [ordered]@{
        MEDICO_SOLICITANTE = "Médico solicitante"; PERSONAL_IMAGENOLOGIA = "Personal de imagenología"
        ADMIN = "Administrador de Imagenología"
    }
    HOS = [ordered]@{ ENFERMERO = "Enfermero"; MEDICO = "Médico"; JEFE_PISO = "Jefe de piso"; ADMIN = "Administrador de Piso Hospitalario" }
}

$Url = $Url.TrimEnd("/")
if (-not $Password) { $Password = Read-Host "Contraseña de $Usuario (rol SEG_ADMIN)" -AsSecureString }

# Login: el token queda solo en memoria de este script.
$cuerpoLogin = @{ nombreUsuario = $Usuario; password = (ConvertFrom-SecureString $Password -AsPlainText) } | ConvertTo-Json
$login = Invoke-WebRequest -Method Post -Uri "$Url/api/auth/login" -ContentType "application/json" `
    -Body $cuerpoLogin -SkipHttpErrorCheck
$cuerpoLogin = $null
if ($login.StatusCode -ne 200) {
    throw "No se pudo iniciar sesión en $Url (HTTP $($login.StatusCode)). Revise usuario, contraseña y que la API esté corriendo."
}
$token = ($login.Content | ConvertFrom-Json).data.attributes.accessToken
$cabeceras = @{ Authorization = "Bearer $token" }

$creados = 0; $existentes = 0; $errores = 0
foreach ($modulo in $catalogo.Keys) {
    foreach ($codigo in $catalogo[$modulo].Keys) {
        $cuerpo = @{ modulo = $modulo; codigo = $codigo; nombre = $catalogo[$modulo][$codigo] } | ConvertTo-Json
        $r = Invoke-WebRequest -Method Post -Uri "$Url/api/roles" -Headers $cabeceras -ContentType "application/json; charset=utf-8" `
            -Body ([Text.Encoding]::UTF8.GetBytes($cuerpo)) -SkipHttpErrorCheck
        switch ($r.StatusCode) {
            201 { $creados++; Write-Host ("  creado     {0}_{1}" -f $modulo, $codigo) -ForegroundColor Green }
            409 { $existentes++; Write-Host ("  ya existía {0}_{1}" -f $modulo, $codigo) -ForegroundColor DarkGray }
            401 { throw "El token no es válido o expiró (HTTP 401)." }
            403 { throw "El usuario $Usuario no tiene el rol SEG_ADMIN (HTTP 403)." }
            default { $errores++; Write-Host ("  ERROR {0} {1}_{2}: {3}" -f $r.StatusCode, $modulo, $codigo, $r.Content) -ForegroundColor Red }
        }
    }
}
$token = $null

$total = ($catalogo.Values | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
Write-Host "`nCatálogo: $total roles. Creados: $creados. Ya existían: $existentes. Errores: $errores."
if ($errores -gt 0) { exit 1 }
