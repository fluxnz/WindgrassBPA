using System;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable
namespace WindgrassBPA.Infrastructure.Data.Migrations;

[DbContext(typeof(WindgrassBPADbContext))]
[Migration("20261205230000_ToolInstallRequests")]
public partial class ToolInstallRequests : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.CreateTable(
        name: "ToolInstallRequests",
        columns: table => new
        {
            Tool = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
            Status = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
            RequestedBy = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
            RequestedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
            CompletedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
            Result = table.Column<string>(type: "nvarchar(2000)", maxLength: 2000, nullable: true)
        },
        constraints: table => table.PrimaryKey("PK_ToolInstallRequests", x => x.Tool));

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.DropTable("ToolInstallRequests");
}
