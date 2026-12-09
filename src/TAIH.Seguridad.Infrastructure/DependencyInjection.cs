using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Infrastructure.Auth;
using TAIH.Seguridad.Infrastructure.Persistence;

namespace TAIH.Seguridad.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("Seguridad");
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new InvalidOperationException("Falta ConnectionStrings:Seguridad (variable ConnectionStrings__Seguridad).");

        services.AddDbContext<SeguridadDbContext>(options => options.UseNpgsql(connectionString));
        services.AddSingleton<PasswordHashService>();
        services.AddSingleton<IPasswordHasher>(provider => provider.GetRequiredService<PasswordHashService>());
        services.AddScoped<ILoginRepository, LoginRepository>();
        services.AddScoped<IUserAdministrationRepository, UserAdministrationRepository>();
        services.AddScoped<IRoleAdministrationRepository, RoleAdministrationRepository>();
        return services;
    }
}
