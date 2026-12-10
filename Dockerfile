# syntax=docker/dockerfile:1

# --- Compilación: el SDK solo existe en esta etapa y no llega a la imagen final ---
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src

# Restaurar primero solo con los .csproj aprovecha la caché de capas.
COPY Directory.Build.props ./
COPY src/TAIH.Seguridad.Domain/TAIH.Seguridad.Domain.csproj src/TAIH.Seguridad.Domain/
COPY src/TAIH.Seguridad.Application/TAIH.Seguridad.Application.csproj src/TAIH.Seguridad.Application/
COPY src/TAIH.Seguridad.Infrastructure/TAIH.Seguridad.Infrastructure.csproj src/TAIH.Seguridad.Infrastructure/
COPY src/TAIH.Seguridad.SecurityLibrary/TAIH.Seguridad.SecurityLibrary.csproj src/TAIH.Seguridad.SecurityLibrary/
COPY src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj src/TAIH.Seguridad.Api/
# NuGetAudit (Directory.Build.props) revisa las dependencias, incluidas las transitivas.
RUN dotnet restore src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj

COPY src/ src/
RUN dotnet publish src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj \
    --configuration Release --no-restore --output /app/publish /p:UseAppHost=false

# --- Ejecución: imagen "chiseled" de Ubuntu ---
# Sin shell, sin gestor de paquetes y sin usuario root: menos paquetes con CVE y menos superficie de ataque.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app/publish .

ENV ASPNETCORE_HTTP_PORTS=8080 \
    ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_EnableDiagnostics=0
EXPOSE 8080
# Usuario sin privilegios (UID 1654) que trae la imagen chiseled.
USER $APP_UID
ENTRYPOINT ["dotnet", "TAIH.Seguridad.Api.dll"]
