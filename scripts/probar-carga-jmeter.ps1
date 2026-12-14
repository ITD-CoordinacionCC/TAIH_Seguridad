<#
.SYNOPSIS
    Ataque de denegación de servicio (DoS) contra SEG con Apache JMeter, en modo consola, y resumen del resultado.

.DESCRIPTION
    Ejecuta pruebas-carga\seg-ataque-dos.jmx: payload grande, fuerza bruta al login, inundación de peticiones,
    un grupo de usuarios legítimos durante el ataque y una comprobación de salud al final.
    Deja el reporte HTML de JMeter en pruebas-carga\resultados\<fecha>\reporte\index.html (ignorado por git).

    Requisitos:
      - PowerShell 7 y Java (JMeter 5.6 necesita Java 8 o posterior).
      - Apache JMeter 5.6 descomprimido (https://jmeter.apache.org/download_jmeter.cgi). Se busca en -JMeterHome,
        en la variable JMETER_HOME, en el PATH, en C:\apache-jmeter-* y en %USERPROFILE%\apache-jmeter-*.
      - SEG en ejecución (scripts\ejecutar-api-local.ps1).

    Solo contra SEG local o un ambiente propio: NUNCA contra el ambiente compartido, porque deja a los demás
    módulos sin servicio durante la prueba. Pide la contraseña del SEG_ADMIN solo para obtener el token del
    usuario legítimo; el token se guarda en un archivo temporal que se borra al terminar.

.EXAMPLE
    .\scripts\probar-carga-jmeter.ps1

.EXAMPLE
    # Más carga y más tiempo
    .\scripts\probar-carga-jmeter.ps1 -HilosLogin 500 -HilosInundacion 1000 -DuracionSegundos 300
#>
param(
    [string]$Url = "http://localhost:5089",
    [string]$JMeterHome = "",
    [int]$HilosLogin = 200,
    [int]$HilosInundacion = 300,
    [int]$HilosNormales = 20,
    [int]$RampaSegundos = 10,
    [int]$DuracionSegundos = 120,
    [string]$Usuario = "admin.seg",
    [securestring]$Password
)

$ErrorActionPreference = "Stop"
$raiz = Split-Path $PSScriptRoot -Parent
$plan = Join-Path $raiz "pruebas-carga\seg-ataque-dos.jmx"
$uri = [Uri]$Url

# --- JMeter ---
$candidatos = @()
if ($JMeterHome) { $candidatos += $JMeterHome }
if ($env:JMETER_HOME) { $candidatos += $env:JMETER_HOME }
$enPath = (Get-Command jmeter.bat -ErrorAction SilentlyContinue).Source
if ($enPath) { $candidatos += (Split-Path (Split-Path $enPath -Parent) -Parent) }
$candidatos += Get-ChildItem "C:\apache-jmeter-*", "$env:USERPROFILE\apache-jmeter-*", "$env:USERPROFILE\Downloads\apache-jmeter-*" -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | ForEach-Object FullName
$jmeter = $candidatos | ForEach-Object { Join-Path $_ "bin\jmeter.bat" } | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $jmeter) {
    throw "No se encontró JMeter. Descárguelo de https://jmeter.apache.org/download_jmeter.cgi, descomprímalo (por ejemplo en C:\apache-jmeter-5.6.3) e indique -JMeterHome."
}
if (-not (Get-Command java -ErrorAction SilentlyContinue)) { throw "JMeter necesita Java en el PATH." }

# --- SEG y token del usuario legítimo ---
try { $salud = Invoke-WebRequest "$Url/api/health" -SkipHttpErrorCheck -TimeoutSec 10 }
catch { throw "SEG no responde en $Url. Inicie scripts\ejecutar-api-local.ps1." }
if ([int]$salud.StatusCode -ne 200) { throw "SEG respondió $([int]$salud.StatusCode) en /api/health antes de empezar." }

if (-not $Password) { $Password = Read-Host "Contraseña de $Usuario en SEG (para el usuario legítimo)" -AsSecureString }
$credencial = [Net.NetworkCredential]::new("", $Password).Password
$login = Invoke-WebRequest -Method POST "$Url/api/auth/login" -ContentType "application/json" -SkipHttpErrorCheck `
    -Body (@{ nombreUsuario = $Usuario; password = $credencial } | ConvertTo-Json)
$credencial = $null
if ([int]$login.StatusCode -eq 429) { throw "El login está en su límite por minuto (429). Espere un minuto y repita." }
if ([int]$login.StatusCode -ne 200) { throw "No se pudo iniciar sesión como $Usuario (HTTP $([int]$login.StatusCode))." }
$archivoToken = New-TemporaryFile
Set-Content $archivoToken ($login.Content | ConvertFrom-Json).data.attributes.accessToken -NoNewline -Encoding utf8NoBOM

# --- Ejecución ---
$salida = Join-Path $raiz ("pruebas-carga\resultados\" + (Get-Date -Format "yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Force $salida | Out-Null
$jtl = Join-Path $salida "resultados.jtl"
$reporte = Join-Path $salida "reporte"
$total = $DuracionSegundos + 5 + 65
Write-Host "`nAtaque contra $Url durante $DuracionSegundos s: $HilosLogin hilos de fuerza bruta, $HilosInundacion de inundación y $HilosNormales usuarios legítimos." -ForegroundColor Cyan
Write-Host "Duración aproximada: $([Math]::Ceiling($total / 60)) min (incluye 65 s de espera para comprobar la salud al final).`n"

try {
    & $jmeter -n -t $plan -l $jtl -e -o $reporte `
        "-Jhost=$($uri.Host)" "-Jpuerto=$($uri.Port)" "-Jprotocolo=$($uri.Scheme)" `
        "-Jhilos_login=$HilosLogin" "-Jhilos_inundacion=$HilosInundacion" "-Jhilos_normales=$HilosNormales" `
        "-Jrampa=$RampaSegundos" "-Jduracion=$DuracionSegundos" "-Jarchivo_token=$($archivoToken.FullName)" `
        "-Jjmeter.save.saveservice.output_format=csv" "-Jjmeter.save.saveservice.assertion_results_failure_message=true"
    if ($LASTEXITCODE -ne 0) { throw "JMeter terminó con código $LASTEXITCODE." }
}
finally {
    Remove-Item $archivoToken -Force -ErrorAction SilentlyContinue
}

# --- Resumen ---
$filas = Import-Csv $jtl
Write-Host "`n== Resultado por escenario" -ForegroundColor Cyan
$filas | Group-Object label | ForEach-Object {
    $codigos = $_.Group | Group-Object { $_.responseCode -match '^\d{3}$' ? $_.responseCode : "sin respuesta" } |
        Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }
    $tiempos = $_.Group | ForEach-Object { [int]$_.elapsed } | Sort-Object
    $p95 = $tiempos[[Math]::Min($tiempos.Count - 1, [int][Math]::Floor($tiempos.Count * 0.95))]
    [pscustomobject]@{ Escenario = $_.Name; Peticiones = $_.Count; Codigos = $codigos -join "  "; "p95 (ms)" = $p95 }
} | Format-Table -AutoSize | Out-Host

$segundos = (([long]($filas | Measure-Object timeStamp -Maximum).Maximum) - ([long]($filas | Measure-Object timeStamp -Minimum).Minimum)) / 1000
$errores5xx = @($filas | Where-Object { $_.responseCode -match '^5\d\d$' })
$sinRespuesta = @($filas | Where-Object { $_.responseCode -notmatch '^\d{3}$' })
$deEscenario = { param($nombre) @($filas | Where-Object label -like "$nombre*") }
$comprobaciones = @(
    @{ Nombre = "Ninguna respuesta 5xx"; Ok = $errores5xx.Count -eq 0; Detalle = "$($errores5xx.Count) respuestas 5xx" }
    @{ Nombre = "Fuerza bruta frenada con 429"; Ok = @((& $deEscenario "Login") | Where-Object responseCode -eq "429").Count -gt 0
       Detalle = "$(@((& $deEscenario 'Login') | Where-Object responseCode -eq '401').Count) intentos llegaron a validarse (401)" }
    @{ Nombre = "Inundación frenada con 429"; Ok = @((& $deEscenario "Inundacion") | Where-Object responseCode -eq "429").Count -gt 0
       Detalle = "$(@((& $deEscenario 'Inundacion') | Where-Object responseCode -eq '200').Count) peticiones atendidas (200)" }
    @{ Nombre = "Payload grande rechazado (413)"; Ok = @((& $deEscenario "Payload") | Where-Object responseCode -eq "413").Count -gt 0
       Detalle = "$(@((& $deEscenario 'Payload') | Where-Object responseCode -eq '413').Count) de $((& $deEscenario 'Payload').Count)" }
    @{ Nombre = "SEG sigue en pie al final (/api/health 200)"; Ok = @((& $deEscenario "Salud despues") | Where-Object responseCode -eq "200").Count -eq 1
       Detalle = (@(& $deEscenario "Salud despues") | ForEach-Object responseCode) -join "," }
)
Write-Host ("Total: {0:N0} peticiones en {1:N0} s ({2:N0} por segundo); sin respuesta (conexión rechazada o tiempo agotado): {3}" -f `
    $filas.Count, $segundos, ($filas.Count / [Math]::Max(1, $segundos)), $sinRespuesta.Count)
foreach ($c in $comprobaciones) {
    Write-Host ("  [{0}] {1} ({2})" -f ($c.Ok ? "OK   " : "FALLO"), $c.Nombre, $c.Detalle) -ForegroundColor ($c.Ok ? "Green" : "Red")
}
Write-Host "`nReporte HTML: $(Join-Path $reporte 'index.html')"
if ($comprobaciones | Where-Object { -not $_.Ok }) { exit 1 }
