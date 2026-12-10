using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TAIH.Seguridad.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CompleteSecuritySchema : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "activo",
                schema: "seguridad",
                table: "usuario_rol",
                type: "boolean",
                nullable: false,
                defaultValue: true);

            migrationBuilder.AddColumn<DateTime>(
                name: "revocado_utc",
                schema: "seguridad",
                table: "usuario_rol",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<DateTime>(
                name: "actualizado_utc",
                schema: "seguridad",
                table: "usuario",
                type: "timestamp with time zone",
                nullable: false,
                defaultValueSql: "CURRENT_TIMESTAMP");

            migrationBuilder.AddColumn<DateTime>(
                name: "bloqueado_hasta_utc",
                schema: "seguridad",
                table: "usuario",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "intentos_fallidos",
                schema: "seguridad",
                table: "usuario",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.CreateTable(
                name: "bitacora_actividad",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    usuario_id = table.Column<Guid>(type: "uuid", nullable: true),
                    tipo_actor = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    actor_externo_id = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    modulo_origen = table.Column<string>(type: "character varying(10)", maxLength: 10, nullable: false),
                    accion = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    recurso = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                    resultado = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    fecha_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    detalles = table.Column<string>(type: "jsonb", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_bitacora_actividad", x => x.id);
                    table.ForeignKey(
                        name: "FK_bitacora_actividad_usuario_usuario_id",
                        column: x => x.usuario_id,
                        principalSchema: "seguridad",
                        principalTable: "usuario",
                        principalColumn: "id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "evento_seguridad",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    modulo_origen = table.Column<string>(type: "character varying(10)", maxLength: 10, nullable: false),
                    referencia_externa = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    tipo = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    recibido_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    estado_procesamiento = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    datos = table.Column<string>(type: "jsonb", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_evento_seguridad", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "hallazgo_seguridad",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    tipo = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    referencia = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: false),
                    titulo = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    severidad = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    estado = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    detectado_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    resuelto_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    detalles = table.Column<string>(type: "jsonb", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_hallazgo_seguridad", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "incidente_seguridad",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    codigo = table.Column<string>(type: "character varying(80)", maxLength: 80, nullable: false),
                    titulo = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    descripcion = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: false),
                    severidad = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    estado = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    detectado_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    cerrado_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_incidente_seguridad", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "permiso",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    modulo = table.Column<string>(type: "character varying(10)", maxLength: 10, nullable: false),
                    codigo = table.Column<string>(type: "character varying(80)", maxLength: 80, nullable: false),
                    nombre = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    descripcion = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_permiso", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "resultado_prueba_seguridad",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    identificador_prueba = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    tipo = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    resultado = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    ejecutada_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    detalles = table.Column<string>(type: "jsonb", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_resultado_prueba_seguridad", x => x.id);
                });

            migrationBuilder.CreateTable(
                name: "sesion_usuario",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    usuario_id = table.Column<Guid>(type: "uuid", nullable: false),
                    emitida_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    expira_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    revocada_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    direccion_ip = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    agente_usuario = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_sesion_usuario", x => x.id);
                    table.ForeignKey(
                        name: "FK_sesion_usuario_usuario_usuario_id",
                        column: x => x.usuario_id,
                        principalSchema: "seguridad",
                        principalTable: "usuario",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "alerta_seguridad",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    incidente_id = table.Column<Guid>(type: "uuid", nullable: true),
                    codigo = table.Column<string>(type: "character varying(80)", maxLength: 80, nullable: false),
                    origen = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    severidad = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    estado = table.Column<string>(type: "character varying(30)", maxLength: 30, nullable: false),
                    descripcion = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: false),
                    generada_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    atendida_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_alerta_seguridad", x => x.id);
                    table.ForeignKey(
                        name: "FK_alerta_seguridad_incidente_seguridad_incidente_id",
                        column: x => x.incidente_id,
                        principalSchema: "seguridad",
                        principalTable: "incidente_seguridad",
                        principalColumn: "id",
                        onDelete: ReferentialAction.SetNull);
                });

            migrationBuilder.CreateTable(
                name: "rol_permiso",
                schema: "seguridad",
                columns: table => new
                {
                    rol_id = table.Column<Guid>(type: "uuid", nullable: false),
                    permiso_id = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_rol_permiso", x => new { x.rol_id, x.permiso_id });
                    table.ForeignKey(
                        name: "FK_rol_permiso_permiso_permiso_id",
                        column: x => x.permiso_id,
                        principalSchema: "seguridad",
                        principalTable: "permiso",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_rol_permiso_rol_rol_id",
                        column: x => x.rol_id,
                        principalSchema: "seguridad",
                        principalTable: "rol",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_alerta_seguridad_estado_generada_utc",
                schema: "seguridad",
                table: "alerta_seguridad",
                columns: new[] { "estado", "generada_utc" });

            migrationBuilder.CreateIndex(
                name: "IX_alerta_seguridad_incidente_id",
                schema: "seguridad",
                table: "alerta_seguridad",
                column: "incidente_id");

            migrationBuilder.CreateIndex(
                name: "IX_bitacora_actividad_fecha_utc",
                schema: "seguridad",
                table: "bitacora_actividad",
                column: "fecha_utc");

            migrationBuilder.CreateIndex(
                name: "IX_bitacora_actividad_modulo_origen_fecha_utc",
                schema: "seguridad",
                table: "bitacora_actividad",
                columns: new[] { "modulo_origen", "fecha_utc" });

            migrationBuilder.CreateIndex(
                name: "IX_bitacora_actividad_usuario_id",
                schema: "seguridad",
                table: "bitacora_actividad",
                column: "usuario_id");

            migrationBuilder.CreateIndex(
                name: "IX_evento_seguridad_estado_procesamiento_recibido_utc",
                schema: "seguridad",
                table: "evento_seguridad",
                columns: new[] { "estado_procesamiento", "recibido_utc" });

            migrationBuilder.CreateIndex(
                name: "IX_evento_seguridad_modulo_origen_referencia_externa",
                schema: "seguridad",
                table: "evento_seguridad",
                columns: new[] { "modulo_origen", "referencia_externa" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_hallazgo_seguridad_estado_severidad",
                schema: "seguridad",
                table: "hallazgo_seguridad",
                columns: new[] { "estado", "severidad" });

            migrationBuilder.CreateIndex(
                name: "IX_hallazgo_seguridad_tipo_referencia",
                schema: "seguridad",
                table: "hallazgo_seguridad",
                columns: new[] { "tipo", "referencia" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_incidente_seguridad_codigo",
                schema: "seguridad",
                table: "incidente_seguridad",
                column: "codigo",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_incidente_seguridad_estado_severidad",
                schema: "seguridad",
                table: "incidente_seguridad",
                columns: new[] { "estado", "severidad" });

            migrationBuilder.CreateIndex(
                name: "IX_permiso_modulo_codigo",
                schema: "seguridad",
                table: "permiso",
                columns: new[] { "modulo", "codigo" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_resultado_prueba_seguridad_ejecutada_utc",
                schema: "seguridad",
                table: "resultado_prueba_seguridad",
                column: "ejecutada_utc");

            migrationBuilder.CreateIndex(
                name: "IX_rol_permiso_permiso_id",
                schema: "seguridad",
                table: "rol_permiso",
                column: "permiso_id");

            migrationBuilder.CreateIndex(
                name: "IX_sesion_usuario_usuario_id_expira_utc",
                schema: "seguridad",
                table: "sesion_usuario",
                columns: new[] { "usuario_id", "expira_utc" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "alerta_seguridad",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "bitacora_actividad",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "evento_seguridad",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "hallazgo_seguridad",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "resultado_prueba_seguridad",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "rol_permiso",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "sesion_usuario",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "incidente_seguridad",
                schema: "seguridad");

            migrationBuilder.DropTable(
                name: "permiso",
                schema: "seguridad");

            migrationBuilder.DropColumn(
                name: "activo",
                schema: "seguridad",
                table: "usuario_rol");

            migrationBuilder.DropColumn(
                name: "revocado_utc",
                schema: "seguridad",
                table: "usuario_rol");

            migrationBuilder.DropColumn(
                name: "actualizado_utc",
                schema: "seguridad",
                table: "usuario");

            migrationBuilder.DropColumn(
                name: "bloqueado_hasta_utc",
                schema: "seguridad",
                table: "usuario");

            migrationBuilder.DropColumn(
                name: "intentos_fallidos",
                schema: "seguridad",
                table: "usuario");
        }
    }
}
