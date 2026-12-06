using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations
{
    [DbContext(typeof(WindgrassBPADbContext))]
    [Migration("20261204130000_FrameworkControls")]
    public partial class FrameworkControls : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "FrameworkControls",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    FrameworkId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    ControlId = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    Title = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: false),
                    Profile = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    EvidenceKey = table.Column<string>(type: "nvarchar(300)", maxLength: 300, nullable: false),
                    Operator = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    Expected = table.Column<string>(type: "nvarchar(500)", maxLength: 500, nullable: false),
                    Severity = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    Source = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_FrameworkControls", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_FrameworkControls_FrameworkId_ControlId",
                table: "FrameworkControls",
                columns: new[] { "FrameworkId", "ControlId" },
                unique: true);
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "FrameworkControls");
        }
    }
}
