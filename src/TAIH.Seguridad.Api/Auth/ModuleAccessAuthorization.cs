using Microsoft.AspNetCore.Authorization;

namespace TAIH.Seguridad.Api.Auth;

public sealed class ModuleAccessRequirement : IAuthorizationRequirement { }

public sealed class ModuleAccessAuthorizationHandler(IHttpContextAccessor httpContextAccessor)
    : AuthorizationHandler<ModuleAccessRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ModuleAccessRequirement requirement)
    {
        var module = httpContextAccessor.HttpContext?.Request.RouteValues["modulo"]?.ToString();
        if (!string.IsNullOrWhiteSpace(module) && context.User.FindAll("modulo")
                .Any(claim => string.Equals(claim.Value, module, StringComparison.OrdinalIgnoreCase)))
            context.Succeed(requirement);

        return Task.CompletedTask;
    }
}
