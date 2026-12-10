using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Application.Queries;
using TAIH.Seguridad.Infrastructure.Auth;
using TAIH.Seguridad.Infrastructure.Persistence;
using TAIH.Seguridad.Infrastructure.Persistence.Lectura;

namespace TAIH.Seguridad.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("Seguridad");
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new InvalidOperationException("Falta ConnectionStrings:Seguridad (variable ConnectionStrings__Seguridad).");

        // Escritura (comandos): base primaria.
        services.AddDbContext<SeguridadDbContext>(options => options.UseNpgsql(connectionString));

        // Lectura (consultas): réplica. Sin réplica configurada, las consultas van a la primaria.
        var lecturaConnectionString = configuration.GetConnectionString("SeguridadLectura");
        var usaReplica = !string.IsNullOrWhiteSpace(lecturaConnectionString);
        services.AddSingleton(new SeguridadLecturaContextFactory(
            usaReplica ? lecturaConnectionString! : connectionString, usaReplica));
        services.TryAddSingleton(TimeProvider.System);
        services.AddScoped<ISeguridadLecturaRepository, SeguridadLecturaRepository>();

        services.AddSingleton<PasswordHashService>();
        services.AddSingleton<IPasswordHasher>(provider => provider.GetRequiredService<PasswordHashService>());
        services.AddScoped<ILoginRepository, LoginRepository>();
        services.AddScoped<IUserAdministrationRepository, UserAdministrationRepository>();
        services.AddScoped<IRoleAdministrationRepository, RoleAdministrationRepository>();
        services.AddScoped<Application.Aplicaciones.IAplicacionClienteRepository, AplicacionClienteRepository>();
        services.AddScoped<ISesionRepository, SesionRepository>();
        return services;
    }
}
