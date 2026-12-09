namespace TAIH.Seguridad.Domain.Entities;

public sealed class Rol
{
    private Rol() { }

    public Rol(string modulo, string codigo, string nombre)
    {
        Modulo = modulo.Trim().ToUpperInvariant();
        Codigo = codigo.Trim().ToUpperInvariant();
        Nombre = nombre.Trim();
    }

    public Guid Id { get; private set; }
    public string Modulo { get; private set; } = string.Empty;
    public string Codigo { get; private set; } = string.Empty;
    public string Nombre { get; private set; } = string.Empty;
    public ICollection<UsuarioRol> Usuarios { get; private set; } = new List<UsuarioRol>();
}
