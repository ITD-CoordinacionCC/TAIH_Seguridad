using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class SeguridadDbContext(DbContextOptions<SeguridadDbContext> options) : DbContext(options)
{
    public DbSet<Usuario> Usuarios => Set<Usuario>();
    public DbSet<Rol> Roles => Set<Rol>();
    public DbSet<UsuarioRol> UsuariosRoles => Set<UsuarioRol>();
    public DbSet<Permiso> Permisos => Set<Permiso>();
    public DbSet<RolPermiso> RolesPermisos => Set<RolPermiso>();
    public DbSet<SesionUsuario> Sesiones => Set<SesionUsuario>();
    public DbSet<AplicacionCliente> Aplicaciones => Set<AplicacionCliente>();
    public DbSet<BitacoraActividad> BitacoraActividades => Set<BitacoraActividad>();
    public DbSet<EventoSeguridad> EventosSeguridad => Set<EventoSeguridad>();
    public DbSet<IncidenteSeguridad> IncidentesSeguridad => Set<IncidenteSeguridad>();
    public DbSet<AlertaSeguridad> AlertasSeguridad => Set<AlertaSeguridad>();
    public DbSet<HallazgoSeguridad> HallazgosSeguridad => Set<HallazgoSeguridad>();
    public DbSet<ResultadoPruebaSeguridad> ResultadosPruebasSeguridad => Set<ResultadoPruebaSeguridad>();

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
            entity.Property(x => x.IntentosFallidos).HasColumnName("intentos_fallidos").HasDefaultValue(0).IsRequired();
            entity.Property(x => x.BloqueadoHastaUtc).HasColumnName("bloqueado_hasta_utc");
            entity.Property(x => x.CreadoUtc).HasColumnName("creado_utc").IsRequired();
            entity.Property(x => x.ActualizadoUtc).HasColumnName("actualizado_utc").HasDefaultValueSql("CURRENT_TIMESTAMP").IsRequired();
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
            entity.Property(x => x.RevocadoUtc).HasColumnName("revocado_utc");
            entity.Property(x => x.Activo).HasColumnName("activo").HasDefaultValue(true).IsRequired();
            entity.HasOne(x => x.Usuario).WithMany(x => x.Roles).HasForeignKey(x => x.UsuarioId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(x => x.Rol).WithMany(x => x.Usuarios).HasForeignKey(x => x.RolId).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<Permiso>(entity =>
        {
            entity.ToTable("permiso");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.Modulo).HasColumnName("modulo").HasMaxLength(10).IsRequired();
            entity.Property(x => x.Codigo).HasColumnName("codigo").HasMaxLength(80).IsRequired();
            entity.Property(x => x.Nombre).HasColumnName("nombre").HasMaxLength(120).IsRequired();
            entity.Property(x => x.Descripcion).HasColumnName("descripcion").HasMaxLength(500);
            entity.HasIndex(x => new { x.Modulo, x.Codigo }).IsUnique();
        });

        modelBuilder.Entity<RolPermiso>(entity =>
        {
            entity.ToTable("rol_permiso");
            entity.HasKey(x => new { x.RolId, x.PermisoId });
            entity.Property(x => x.RolId).HasColumnName("rol_id");
            entity.Property(x => x.PermisoId).HasColumnName("permiso_id");
            entity.HasOne(x => x.Rol).WithMany().HasForeignKey(x => x.RolId).OnDelete(DeleteBehavior.Cascade);
            entity.HasOne(x => x.Permiso).WithMany(x => x.Roles).HasForeignKey(x => x.PermisoId).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<SesionUsuario>(entity =>
        {
            entity.ToTable("sesion_usuario");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.UsuarioId).HasColumnName("usuario_id").IsRequired();
            entity.Property(x => x.EmitidaUtc).HasColumnName("emitida_utc").IsRequired();
            entity.Property(x => x.ExpiraUtc).HasColumnName("expira_utc").IsRequired();
            entity.Property(x => x.RevocadaUtc).HasColumnName("revocada_utc");
            entity.Property(x => x.DireccionIp).HasColumnName("direccion_ip").HasMaxLength(64);
            entity.Property(x => x.AgenteUsuario).HasColumnName("agente_usuario").HasMaxLength(500);
            entity.HasIndex(x => new { x.UsuarioId, x.ExpiraUtc });
            entity.HasOne(x => x.Usuario).WithMany().HasForeignKey(x => x.UsuarioId).OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AplicacionCliente>(entity =>
        {
            entity.ToTable("aplicacion_cliente");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(60).IsRequired();
            entity.Property(x => x.Nombre).HasColumnName("nombre").HasMaxLength(120).IsRequired();
            entity.Property(x => x.Modulo).HasColumnName("modulo").HasMaxLength(10).IsRequired();
            entity.Property(x => x.Tipo).HasColumnName("tipo").HasMaxLength(15).IsRequired();
            entity.Property(x => x.SecretoHash).HasColumnName("secreto_hash").HasMaxLength(100);
            entity.Property(x => x.PermiteClientCredentials).HasColumnName("permite_client_credentials").IsRequired();
            entity.Property(x => x.PermiteAuthorizationCode).HasColumnName("permite_authorization_code").IsRequired();
            entity.Property(x => x.UrisRetorno).HasColumnName("uris_retorno").IsRequired();
            entity.Property(x => x.UrisCierreSesion).HasColumnName("uris_cierre_sesion").IsRequired();
            entity.Property(x => x.UrlInicio).HasColumnName("url_inicio").HasMaxLength(300);
            entity.Property(x => x.Activo).HasColumnName("activo").IsRequired();
            entity.Property(x => x.CreadoUtc).HasColumnName("creado_utc").IsRequired();
            entity.Property(x => x.SecretoRotadoUtc).HasColumnName("secreto_rotado_utc");
            entity.HasIndex(x => x.ClientId).IsUnique();
            entity.ToTable(t =>
            {
                t.HasCheckConstraint("ck_aplicacion_tipo", "tipo IN ('CONFIDENCIAL','PUBLICA')");
                t.HasCheckConstraint("ck_aplicacion_secreto",
                    "(tipo = 'CONFIDENCIAL' AND secreto_hash IS NOT NULL) OR (tipo = 'PUBLICA' AND secreto_hash IS NULL AND NOT permite_client_credentials)");
            });
        });

        modelBuilder.Entity<BitacoraActividad>(entity =>
        {
            entity.ToTable("bitacora_actividad");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.UsuarioId).HasColumnName("usuario_id");
            entity.Property(x => x.TipoActor).HasColumnName("tipo_actor").HasMaxLength(20).IsRequired();
            entity.Property(x => x.ActorExternoId).HasColumnName("actor_externo_id").HasMaxLength(200);
            entity.Property(x => x.ModuloOrigen).HasColumnName("modulo_origen").HasMaxLength(10).IsRequired();
            entity.Property(x => x.Accion).HasColumnName("accion").HasMaxLength(120).IsRequired();
            entity.Property(x => x.Recurso).HasColumnName("recurso").HasMaxLength(300);
            entity.Property(x => x.Resultado).HasColumnName("resultado").HasMaxLength(30).IsRequired();
            entity.Property(x => x.FechaUtc).HasColumnName("fecha_utc").IsRequired();
            entity.Property(x => x.DetallesJson).HasColumnName("detalles").HasColumnType("jsonb");
            entity.HasIndex(x => x.FechaUtc);
            entity.HasIndex(x => new { x.ModuloOrigen, x.FechaUtc });
            entity.HasOne(x => x.Usuario).WithMany().HasForeignKey(x => x.UsuarioId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<EventoSeguridad>(entity =>
        {
            entity.ToTable("evento_seguridad");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.ModuloOrigen).HasColumnName("modulo_origen").HasMaxLength(10).IsRequired();
            entity.Property(x => x.ReferenciaExterna).HasColumnName("referencia_externa").HasMaxLength(200).IsRequired();
            entity.Property(x => x.Tipo).HasColumnName("tipo").HasMaxLength(100).IsRequired();
            entity.Property(x => x.RecibidoUtc).HasColumnName("recibido_utc").IsRequired();
            entity.Property(x => x.EstadoProcesamiento).HasColumnName("estado_procesamiento").HasMaxLength(30).IsRequired();
            entity.Property(x => x.DatosJson).HasColumnName("datos").HasColumnType("jsonb");
            entity.HasIndex(x => new { x.ModuloOrigen, x.ReferenciaExterna }).IsUnique();
            entity.HasIndex(x => new { x.EstadoProcesamiento, x.RecibidoUtc });
        });

        modelBuilder.Entity<IncidenteSeguridad>(entity =>
        {
            entity.ToTable("incidente_seguridad");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.Codigo).HasColumnName("codigo").HasMaxLength(80).IsRequired();
            entity.Property(x => x.Titulo).HasColumnName("titulo").HasMaxLength(200).IsRequired();
            entity.Property(x => x.Descripcion).HasColumnName("descripcion").HasMaxLength(4000).IsRequired();
            entity.Property(x => x.Severidad).HasColumnName("severidad").HasMaxLength(30).IsRequired();
            entity.Property(x => x.Estado).HasColumnName("estado").HasMaxLength(30).IsRequired();
            entity.Property(x => x.DetectadoUtc).HasColumnName("detectado_utc").IsRequired();
            entity.Property(x => x.CerradoUtc).HasColumnName("cerrado_utc");
            entity.HasIndex(x => x.Codigo).IsUnique();
            entity.HasIndex(x => new { x.Estado, x.Severidad });
        });

        modelBuilder.Entity<AlertaSeguridad>(entity =>
        {
            entity.ToTable("alerta_seguridad");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.IncidenteId).HasColumnName("incidente_id");
            entity.Property(x => x.Codigo).HasColumnName("codigo").HasMaxLength(80).IsRequired();
            entity.Property(x => x.Origen).HasColumnName("origen").HasMaxLength(100).IsRequired();
            entity.Property(x => x.Severidad).HasColumnName("severidad").HasMaxLength(30).IsRequired();
            entity.Property(x => x.Estado).HasColumnName("estado").HasMaxLength(30).IsRequired();
            entity.Property(x => x.Descripcion).HasColumnName("descripcion").HasMaxLength(4000).IsRequired();
            entity.Property(x => x.GeneradaUtc).HasColumnName("generada_utc").IsRequired();
            entity.Property(x => x.AtendidaUtc).HasColumnName("atendida_utc");
            entity.HasIndex(x => new { x.Estado, x.GeneradaUtc });
            entity.HasOne(x => x.Incidente).WithMany(x => x.Alertas).HasForeignKey(x => x.IncidenteId).OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<HallazgoSeguridad>(entity =>
        {
            entity.ToTable("hallazgo_seguridad");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.Tipo).HasColumnName("tipo").HasMaxLength(30).IsRequired();
            entity.Property(x => x.Referencia).HasColumnName("referencia").HasMaxLength(300).IsRequired();
            entity.Property(x => x.Titulo).HasColumnName("titulo").HasMaxLength(200).IsRequired();
            entity.Property(x => x.Severidad).HasColumnName("severidad").HasMaxLength(30).IsRequired();
            entity.Property(x => x.Estado).HasColumnName("estado").HasMaxLength(30).IsRequired();
            entity.Property(x => x.DetectadoUtc).HasColumnName("detectado_utc").IsRequired();
            entity.Property(x => x.ResueltoUtc).HasColumnName("resuelto_utc");
            entity.Property(x => x.DetallesJson).HasColumnName("detalles").HasColumnType("jsonb");
            entity.HasIndex(x => new { x.Tipo, x.Referencia }).IsUnique();
            entity.HasIndex(x => new { x.Estado, x.Severidad });
        });

        modelBuilder.Entity<ResultadoPruebaSeguridad>(entity =>
        {
            entity.ToTable("resultado_prueba_seguridad");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            entity.Property(x => x.IdentificadorPrueba).HasColumnName("identificador_prueba").HasMaxLength(200).IsRequired();
            entity.Property(x => x.Tipo).HasColumnName("tipo").HasMaxLength(50).IsRequired();
            entity.Property(x => x.Resultado).HasColumnName("resultado").HasMaxLength(30).IsRequired();
            entity.Property(x => x.EjecutadaUtc).HasColumnName("ejecutada_utc").IsRequired();
            entity.Property(x => x.DetallesJson).HasColumnName("detalles").HasColumnType("jsonb");
            entity.HasIndex(x => x.EjecutadaUtc);
        });
    }
}
