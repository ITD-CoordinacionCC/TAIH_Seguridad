using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class SeguridadDbContext(DbContextOptions<SeguridadDbContext> options) : DbContext(options)
{
    public DbSet<Usuario> Usuarios => Set<Usuario>();
    public DbSet<Rol> Roles => Set<Rol>();
    public DbSet<UsuarioRol> UsuariosRoles => Set<UsuarioRol>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema("seguridad");

        modelBuilder.Entity<Usuario>(entity =>
        {
            entity.ToTable("usuario");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.PersonalUuid).HasColumnName("personal_uuid").IsRequired();
            entity.Property(x => x.NombreUsuario).HasColumnName("nombre_usuario").HasMaxLength(100).IsRequired();
            entity.Property(x => x.PasswordHash).HasColumnName("password_hash").HasMaxLength(256).IsRequired();
            entity.Property(x => x.Activo).HasColumnName("activo").IsRequired();
            entity.Property(x => x.CreadoUtc).HasColumnName("creado_utc").IsRequired();
            entity.HasIndex(x => x.NombreUsuario).IsUnique();
            entity.HasIndex(x => x.PersonalUuid).IsUnique();
        });

        modelBuilder.Entity<Rol>(entity =>
        {
            entity.ToTable("rol");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedOnAdd();
            entity.Property(x => x.Modulo).HasColumnName("modulo").HasMaxLength(10).IsRequired();
            entity.Property(x => x.Codigo).HasColumnName("codigo").HasMaxLength(50).IsRequired();
            entity.Property(x => x.Nombre).HasColumnName("nombre").HasMaxLength(100).IsRequired();
            entity.HasIndex(x => new { x.Modulo, x.Codigo }).IsUnique();
        });

        modelBuilder.Entity<UsuarioRol>(entity =>
        {
            entity.ToTable("usuario_rol");
            entity.HasKey(x => new { x.UsuarioId, x.RolId });
            entity.Property(x => x.UsuarioId).HasColumnName("usuario_id");
            entity.Property(x => x.RolId).HasColumnName("rol_id");
            entity.Property(x => x.AsignadoUtc).HasColumnName("asignado_utc").IsRequired();
            entity.HasOne(x => x.Usuario).WithMany(x => x.Roles).HasForeignKey(x => x.UsuarioId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(x => x.Rol).WithMany(x => x.Usuarios).HasForeignKey(x => x.RolId).OnDelete(DeleteBehavior.Restrict);
        });
    }
}
