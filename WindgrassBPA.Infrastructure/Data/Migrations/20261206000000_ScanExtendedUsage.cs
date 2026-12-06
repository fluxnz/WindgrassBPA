using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations
{
    /// <inheritdoc />
    public partial class ScanExtendedUsage : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "ExtendedChecksUsed",
                table: "ScanHistory",
                type: "bit",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "ExtendedChecksUsed",
                table: "ScanHistory");
        }
    }
}
