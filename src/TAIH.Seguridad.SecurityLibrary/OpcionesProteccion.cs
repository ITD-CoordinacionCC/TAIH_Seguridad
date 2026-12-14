namespace TAIH.Seguridad.SecurityLibrary;

/// <summary>Sección de configuración <c>Seguridad:Proteccion</c>.</summary>
public sealed class OpcionesProteccion
{
    public const string Seccion = "Seguridad:Proteccion";

    /// <summary>Peticiones por minuto que acepta cada IP en cualquier endpoint (DDoS).</summary>
    public int PeticionesPorMinutoPorIp { get; set; } = 300;

    /// <summary>Intentos de login por minuto por IP (fuerza bruta, JMeter).</summary>
    public int LoginPorMinutoPorIp { get; set; } = 10;

    /// <summary>
    /// Redes desde las que se acepta tráfico, en notación CIDR (por ejemplo 192.168.0.0/16).
    /// Vacía: se acepta cualquier red. La IP local (loopback) siempre se acepta.
    /// </summary>
    public string[] RedesPermitidas { get; set; } = [];

    /// <summary>
    /// Proxies inversos de confianza (nginx, IIS, balanceador), como IP o red CIDR (por ejemplo 10.0.0.5 o 10.0.0.0/24).
    /// Solo de ellos se acepta <c>X-Forwarded-For</c> y <c>X-Forwarded-Proto</c>, así que los límites por IP, el filtro de
    /// red y la bitácora ven la IP real del cliente y no la del proxy. Vacía (sin proxy): esas cabeceras se ignoran,
    /// para que nadie pueda falsificar su IP y saltarse los límites.
    /// </summary>
    public string[] ProxiesConfiables { get; set; } = [];

    /// <summary>Orígenes del navegador autorizados (CORS), por ejemplo la pantalla de login.</summary>
    public string[] OrigenesPermitidos { get; set; } = [];

    /// <summary>Tamaño máximo del cuerpo de una petición.</summary>
    public long TamanoMaximoCuerpoBytes { get; set; } = 256 * 1024;

    /// <summary>Tiempo máximo para recibir las cabeceras (mitiga Slowloris).</summary>
    public int SegundosMaximosCabeceras { get; set; } = 15;

    /// <summary>Rutas que responden JSON; reciben <see cref="CspApi"/>. El resto son páginas y reciben <see cref="CspPaginas"/>.</summary>
    public string[] RutasApi { get; set; } = ["/api", "/openapi"];

    /// <summary>CSP de las respuestas JSON: no se permite cargar nada.</summary>
    public string CspApi { get; set; } =
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    /// <summary>
    /// CSP de las páginas (login): scripts, estilos y llamadas solo al propio sitio; sin scripts en línea
    /// ni eval, así que un script inyectado no se ejecuta (XSS). Formularios solo hacia el propio sitio.
    /// </summary>
    public string CspPaginas { get; set; } =
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'";
}
