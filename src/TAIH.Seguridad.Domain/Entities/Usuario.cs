namespace TAIH.Seguridad.Domain.Entities;

public sealed class Usuario
{
    private Usuario() { }

    public Usuario(Guid personalUuid, string nombreUsuario, string passwordHash)
    {
        Id = Guid.NewGuid();
        PersonalUuid = personalUuid;
        NombreUsuario = nombreUsuario.Trim();
        PasswordHash = passwordHash;
        Activo = true;
        CreadoUtc = DateTime.UtcNow;
        ActualizadoUtc = CreadoUtc;
    }

    public Guid Id { get; private set; }
    public Guid PersonalUuid { get; private set; }
    public string NombreUsuario { get; private set; } = string.Empty;
    public string PasswordHash { get; private set; } = string.Empty;
    public bool Activo { get; private set; }
    public int IntentosFallidos { get; private set; }
    public DateTime? BloqueadoHastaUtc { get; private set; }
    public DateTime CreadoUtc { get; private set; }
    public DateTime ActualizadoUtc { get; private set; }
    public ICollection<UsuarioRol> Roles { get; private set; } = new List<UsuarioRol>();

    public bool EstaBloqueado(DateTime ahoraUtc) => BloqueadoHastaUtc is { } hasta && hasta > ahoraUtc;

    /// <summary>Al llegar a <paramref name="maximoIntentos"/> fallos seguidos, bloquea la cuenta.</summary>
    public void RegistrarIntentoFallido(int maximoIntentos, TimeSpan duracionBloqueo, DateTime ahoraUtc)
    {
        IntentosFallidos++;
        if (IntentosFallidos >= maximoIntentos)
        {
            BloqueadoHastaUtc = ahoraUtc.Add(duracionBloqueo);
            IntentosFallidos = 0;
        }
        ActualizadoUtc = ahoraUtc;
    }

    /// <summary>Reinicia el contador. Devuelve true si hubo algo que guardar.</summary>
    public bool RegistrarAccesoExitoso(DateTime ahoraUtc)
    {
        if (IntentosFallidos == 0 && BloqueadoHastaUtc is null) return false;
        IntentosFallidos = 0;
        BloqueadoHastaUtc = null;
        ActualizadoUtc = ahoraUtc;
        return true;
    }
}
