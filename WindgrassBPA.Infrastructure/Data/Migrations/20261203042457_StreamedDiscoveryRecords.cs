using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations
{
    /// <inheritdoc />
    public partial class StreamedDiscoveryRecords : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<Guid>(
                name: "Generation",
                table: "DiscoveryModuleSnapshots",
                type: "uniqueidentifier",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "DiscoveryRecords",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    DomainId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Module = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: false),
                    Generation = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Name = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Type = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    Detail = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    Related = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    NameHash = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true),
                    RelatedHash = table.Column<string>(type: "nvarchar(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_DiscoveryRecords", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_DiscoveryRecords_DomainId_Module_Generation_NameHash",
                table: "DiscoveryRecords",
                columns: new[] { "DomainId", "Module", "Generation", "NameHash" });

            migrationBuilder.CreateIndex(
                name: "IX_DiscoveryRecords_DomainId_Module_Generation_RelatedHash",
                table: "DiscoveryRecords",
                columns: new[] { "DomainId", "Module", "Generation", "RelatedHash" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "DiscoveryRecords");

            migrationBuilder.DropColumn(
                name: "Generation",
                table: "DiscoveryModuleSnapshots");
        }
    }
}
