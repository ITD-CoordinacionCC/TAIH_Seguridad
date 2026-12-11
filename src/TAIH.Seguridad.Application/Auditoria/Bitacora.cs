namespace TAIH.Seguridad.Application.Auditoria;

/// <summary>
/// Registro de actividades en la bitácora de Seguridad (CU25, CU30).
/// Registrar nunca debe interrumpir la operación: si la base falla, la implementación lo deja en el log y sigue.
/// </summary>
public interface IBitacora
{
    Task RegistrarAsync(Actividad actividad, CancellationToken cancellationToken = default);
}

/// <summary>
/// Una actividad por registrar. <paramref name="Detalles"/> se guarda como JSON; nunca debe llevar
/// contraseñas, secretos ni tokens.
/// </summary>
public sealed record Actividad(
    string Accion,
    string Resultado,
    Guid? UsuarioId = null,
    string? ActorExternoId = null,
    string? Recurso = null,
    IReadOnlyDictionary<string, object?>? Detalles = null,
    string TipoActor = TiposActor.Usuario,
    string ModuloOrigen = "SEG");

public static class TiposActor
{
    public const string Usuario = "USUARIO";
    public const string Servicio = "SERVICIO";
    public const string Anonimo = "ANONIMO";
}

public static class ResultadosActividad
{
    public const string Exito = "EXITO";
    public const string Fallo = "FALLO";
    public const string Denegado = "DENEGADO";

    public static readonly IReadOnlyList<string> Todos = [Exito, Fallo, Denegado];
}

/// <summary>Acciones que registra el propio módulo de Seguridad.</summary>
public static class AccionesSeguridad
{
    public const string Login = "LOGIN";
    public const string SesionCerrada = "SESION_CERRADA";
    public const string AccesoModulo = "ACCESO_MODULO";
    public const string CanjeCodigo = "CANJE_CODIGO";
    public const string TokenServicio = "TOKEN_SERVICIO";
    public const string AutenticacionCliente = "AUTENTICACION_CLIENTE";
    public const string TokenInvalido = "TOKEN_INVALIDO";
    public const string AccesoDenegado = "ACCESO_DENEGADO";
    public const string UsuarioCreado = "USUARIO_CREADO";
    public const string RolCreado = "ROL_CREADO";
    public const string AplicacionRegistrada = "APLICACION_REGISTRADA";
    public const string SecretoRotado = "SECRETO_ROTADO";
}
