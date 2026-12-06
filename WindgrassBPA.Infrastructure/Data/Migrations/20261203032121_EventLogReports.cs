using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace WindgrassBPA.Infrastructure.Data.Migrations
{
    /// <inheritdoc />
    public partial class EventLogReports : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "EventLogCredentials",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false),
                    Account = table.Column<string>(type: "nvarchar(256)", maxLength: 256, nullable: false),
                    ProtectedPassword = table.Column<string>(type: "nvarchar(max)", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EventLogCredentials", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "EventLogReports",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    DomainId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    Name = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    ControllersJson = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    LogName = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    EventIds = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: false),
                    Timeframe = table.Column<string>(type: "nvarchar(8)", maxLength: 8, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EventLogReports", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "EventLogRuns",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    DomainId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ReportId = table.Column<Guid>(type: "uniqueidentifier", nullable: false),
                    ReportName = table.Column<string>(type: "nvarchar(200)", maxLength: 200, nullable: false),
                    ControllersJson = table.Column<string>(type: "nvarchar(max)", nullable: false),
                    LogName = table.Column<string>(type: "nvarchar(32)", maxLength: 32, nullable: false),
                    EventIds = table.Column<string>(type: "nvarchar(1000)", maxLength: 1000, nullable: false),
                    Timeframe = table.Column<string>(type: "nvarchar(8)", maxLength: 8, nullable: false),
                    Status = table.Column<string>(type: "nvarchar(16)", maxLength: 16, nullable: false),
                    QueuedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: false),
                    StartedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    CompletedAtUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    FromUtc = table.Column<DateTimeOffset>(type: "datetimeoffset", nullable: true),
                    ResultsJson = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    Error = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    AiInsight = table.Column<string>(type: "nvarchar(max)", nullable: true),
                    AiError = table.Column<string>(type: "nvarchar(max)", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EventLogRuns", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_EventLogRuns_Status_QueuedAtUtc",
                table: "EventLogRuns",
                columns: new[] { "Status", "QueuedAtUtc" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "EventLogCredentials");

            migrationBuilder.DropTable(
                name: "EventLogReports");

            migrationBuilder.DropTable(
                name: "EventLogRuns");
        }
    }
}
