using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations
{
    /// <inheritdoc />
    public partial class InventoryExplorer : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Country",
                table: "Users",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "Office",
                table: "Users",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ParentContainerDn",
                table: "Users",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ParentContainerHash",
                table: "Users",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ParentContainerDn",
                table: "Groups",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ParentContainerHash",
                table: "Groups",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ParentContainerDn",
                table: "Computers",
                type: "nvarchar(max)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ParentContainerHash",
                table: "Computers",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Users_DomainId_ParentContainerHash",
                table: "Users",
                columns: new[] { "DomainId", "ParentContainerHash" });

            migrationBuilder.CreateIndex(
                name: "IX_Groups_DomainId_ParentContainerHash",
                table: "Groups",
                columns: new[] { "DomainId", "ParentContainerHash" });

            migrationBuilder.CreateIndex(
                name: "IX_Computers_DomainId_ParentContainerHash",
                table: "Computers",
                columns: new[] { "DomainId", "ParentContainerHash" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Users_DomainId_ParentContainerHash",
                table: "Users");

            migrationBuilder.DropIndex(
                name: "IX_Groups_DomainId_ParentContainerHash",
                table: "Groups");

            migrationBuilder.DropIndex(
                name: "IX_Computers_DomainId_ParentContainerHash",
                table: "Computers");

            migrationBuilder.DropColumn(
                name: "Country",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "Office",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "ParentContainerDn",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "ParentContainerHash",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "ParentContainerDn",
                table: "Groups");

            migrationBuilder.DropColumn(
                name: "ParentContainerHash",
                table: "Groups");

            migrationBuilder.DropColumn(
                name: "ParentContainerDn",
                table: "Computers");

            migrationBuilder.DropColumn(
                name: "ParentContainerHash",
                table: "Computers");
        }
    }
}
