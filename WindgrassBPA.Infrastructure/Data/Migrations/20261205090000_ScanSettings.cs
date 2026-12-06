using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations
{
    [DbContext(typeof(WindgrassBPADbContext))]
    [Migration("20261205090000_ScanSettings")]
    public partial class AddScanSettings : Migration
    {
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "ScanSettings",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false),
                    ExtendedChecks = table.Column<bool>(type: "bit", nullable: false),
                    ScopeJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    WorkerIdentity = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: true),
                    WorkerIdentityAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ScanSettings", x => x.Id);
                });
        }

        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(name: "ScanSettings");
        }
    }
}
