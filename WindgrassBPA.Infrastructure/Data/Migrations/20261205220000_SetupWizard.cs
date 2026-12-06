using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations;

[DbContext(typeof(WindgrassBPADbContext))]
[Migration("20261205220000_SetupWizard")]
public partial class SetupWizard : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.AddColumn<bool>("SetupCompleted", "ScanSettings", type: "bit", nullable: false, defaultValue: false);

    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.DropColumn("SetupCompleted", "ScanSettings");
}
