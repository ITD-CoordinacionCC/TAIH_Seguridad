using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace TAIH.Seguridad.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AplicacionesClienteSso : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "aplicacion_cliente",
                schema: "seguridad",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    client_id = table.Column<string>(type: "character varying(60)", maxLength: 60, nullable: false),
                    nombre = table.Column<string>(type: "character varying(120)", maxLength: 120, nullable: false),
                    modulo = table.Column<string>(type: "character varying(10)", maxLength: 10, nullable: false),
                    tipo = table.Column<string>(type: "character varying(15)", maxLength: 15, nullable: false),
                    secreto_hash = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    permite_client_credentials = table.Column<bool>(type: "boolean", nullable: false),
                    permite_authorization_code = table.Column<bool>(type: "boolean", nullable: false),
                    uris_retorno = table.Column<List<string>>(type: "text[]", nullable: false),
                    uris_cierre_sesion = table.Column<List<string>>(type: "text[]", nullable: false),
                    url_inicio = table.Column<string>(type: "character varying(300)", maxLength: 300, nullable: true),
                    activo = table.Column<bool>(type: "boolean", nullable: false),
                    creado_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    secreto_rotado_utc = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_aplicacion_cliente", x => x.id);
                    table.CheckConstraint("ck_aplicacion_secreto", "(tipo = 'CONFIDENCIAL' AND secreto_hash IS NOT NULL) OR (tipo = 'PUBLICA' AND secreto_hash IS NULL AND NOT permite_client_credentials)");
                    table.CheckConstraint("ck_aplicacion_tipo", "tipo IN ('CONFIDENCIAL','PUBLICA')");
                });

            migrationBuilder.CreateIndex(
                name: "IX_aplicacion_cliente_client_id",
                schema: "seguridad",
                table: "aplicacion_cliente",
                column: "client_id",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "aplicacion_cliente",
                schema: "seguridad");
        }
    }
}
