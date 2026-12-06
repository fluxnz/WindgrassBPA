using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WindgrassBPA.Installer;

internal sealed class InstallerForm : Form
{
    private readonly TextBox site = new() { Text = "WindgrassBPA", Dock = DockStyle.Fill };
    private readonly TextBox host = new() { Text = "localhost", Dock = DockStyle.Fill };
    private readonly NumericUpDown port = new() { Minimum = 1, Maximum = 65535, Value = 8080, Dock = DockStyle.Fill };
    private readonly TextBox directory = new() { Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System).Substring(0, 3), "inetpub", "WindgrassBPA"), Dock = DockStyle.Fill };
    private readonly ComboBox certificate = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly CheckBox remote = new() { Text = "Allow remote HTTPS access on all interfaces", AutoSize = true };
    private readonly CheckBox accept = new() { Text = "By clicking Install, I accept the Microsoft SQL Server 2025 Express license terms", Checked = true, AutoSize = true };
    private readonly Button install = new() { Text = "Install", AutoSize = true };
    private readonly Button uninstall = new() { Text = "Uninstall...", AutoSize = true, ForeColor = Color.DarkRed };
    private readonly Button openSite = new() { Text = "Open site", AutoSize = true, Enabled = false };
    private readonly TextBox log = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill };
    private readonly TextBox serviceAccount = new() { Dock = DockStyle.Fill, PlaceholderText = "DOMAIN\\account or DOMAIN\\gmsa$ - blank runs as NETWORK SERVICE" };
    private readonly TextBox servicePassword = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true, PlaceholderText = "Leave blank for a group managed service account" };
    private bool running;
    private string? installedUrl;

    public InstallerForm()
    {
        Text = "WindgrassBPA Setup";
        Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        MinimumSize = new Size(720, 680);
        Size = new Size(850, 780);
        StartPosition = FormStartPosition.CenterScreen;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Padding = new Padding(16), ColumnCount = 2,
            RowCount = 15, AutoScroll = true
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        Controls.Add(layout);

        using var logoStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("WindgrassBPA.Installer.Logo.png")
            ?? throw new InvalidOperationException("The installer logo resource is missing.");
        using var logoImage = Image.FromStream(logoStream);
        var logo = new PictureBox
        {
            Image = new Bitmap(logoImage), Size = new Size(88, 88),
            SizeMode = PictureBoxSizeMode.Zoom, Margin = new Padding(0, 0, 12, 0)
        };
        var intro = new Label
        {
            Text = "Requires a domain-joined workstation or member server. New installations only; existing installations are not upgraded. Installs IIS, .NET hosting, PowerShell, AD tools and SQL Server Express. Bundled Nmap is copied without installing Npcap. Interrupted installations may require manual cleanup.",
            AutoSize = true, MaximumSize = new Size(560, 0), Margin = new Padding(0, 0, 0, 12)
        };
        var heading = new TableLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, ColumnCount = 2 };
        heading.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        heading.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        heading.Controls.Add(logo, 0, 0);
        heading.Controls.Add(intro, 1, 0);
        layout.Controls.Add(heading, 0, 0);
        layout.SetColumnSpan(heading, 2);
        FormClosed += (_, _) => logo.Image.Dispose();
        AddField(layout, 1, "IIS site name", site);
        AddField(layout, 2, "Site DNS name", host);
        AddField(layout, 3, "Port", port);
        var pathPanel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, AutoSize = true };
        pathPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        pathPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        pathPanel.Controls.Add(directory, 0, 0);
        var browse = new Button { Text = "Browse...", AutoSize = true };
        browse.Click += (_, _) =>
        {
            using var dialog = new FolderBrowserDialog { Description = "Choose the parent folder for a new WindgrassBPA installation directory." };
            if (dialog.ShowDialog(this) == DialogResult.OK)
                directory.Text = Path.Combine(dialog.SelectedPath, "WindgrassBPA");
        };
        pathPanel.Controls.Add(browse, 1, 0);
        AddField(layout, 4, "Installation directory", pathPanel);
        AddField(layout, 5, "HTTPS certificate", certificate);
        AddField(layout, 6, "Service account (optional)", serviceAccount);
        AddField(layout, 7, "Service account password", servicePassword);
        layout.Controls.Add(remote, 1, 8);
        layout.Controls.Add(accept, 1, 9);
        var terms = new LinkLabel { Text = "Read Microsoft SQL Server license terms", AutoSize = true };
        terms.LinkClicked += (_, _) => OpenUrl("https://www.microsoft.com/content/dam/microsoft/usetm/documents/sql-server/sql-server-2025-developer%2c-express%2c-evaluation/retail/SQL_Server_2025_Developer_Express_and_Evaluation_Edition_English.pdf");
        layout.Controls.Add(terms, 1, 10);
        var uninstallWarning = new Label
        {
            Text = "Uninstall removes the WindgrassBPA site, application files, discovery service, setup group and database. SQL Server and installed Windows features are retained.",
            AutoSize = true, MaximumSize = new Size(720, 0), ForeColor = Color.DarkRed, Margin = new Padding(0, 6, 0, 8)
        };
        layout.Controls.Add(uninstallWarning, 0, 11);
        layout.SetColumnSpan(uninstallWarning, 2);
        var actions = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        actions.Controls.Add(install);
        actions.Controls.Add(uninstall);
        actions.Controls.Add(openSite);
        layout.Controls.Add(actions, 1, 12);
        layout.Controls.Add(new Label { Text = "Installation progress", AutoSize = true }, 0, 13);
        layout.SetColumnSpan(log, 2);
        layout.Controls.Add(log, 0, 14);
        for (var i = 0; i < 14; i++) layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        certificate.Items.Add(new CertificateChoice("", "No certificate - localhost HTTP only"));
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            foreach (var cert in store.Certificates)
            {
                if (cert.HasPrivateKey && cert.NotBefore <= DateTime.Now && cert.NotAfter > DateTime.Now)
                    certificate.Items.Add(new CertificateChoice(cert.Thumbprint, $"{cert.Subject}  [{cert.Thumbprint}]"));
            }
        }
        catch (CryptographicException ex)
        {
            MessageBox.Show(this, $"Could not read the computer certificate store: {ex.Message}", Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        certificate.SelectedIndex = 0;
        install.Click += async (_, _) => await InstallAsync();
        uninstall.Click += async (_, _) => await UninstallAsync();
        openSite.Click += (_, _) =>
        {
            if (installedUrl is not null) OpenUrl(installedUrl);
        };
        FormClosing += (_, e) =>
        {
            if (running)
            {
                e.Cancel = true;
                MessageBox.Show(this, "Wait for installation to finish before closing.", Text);
            }
        };
    }

    private static void AddField(TableLayoutPanel layout, int row, string label, Control control)
    {
        layout.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
        layout.Controls.Add(control, 1, row);
    }

    private static void OpenUrl(string url) => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });

    private async Task InstallAsync()
    {
        var selected = (CertificateChoice)certificate.SelectedItem!;
        var account = serviceAccount.Text.Trim();
        if (account.Length != 0 && (!System.Text.RegularExpressions.Regex.IsMatch(account, @"^[A-Za-z0-9._-]+\\[A-Za-z0-9._-]+\$?$") ||
            (!account.EndsWith('$') && servicePassword.Text.Length == 0)))
        {
            MessageBox.Show(this, "Enter the service account as DOMAIN\\name with its password, or DOMAIN\\name$ for a group managed service account.", Text);
            return;
        }
        if (Uri.CheckHostName(host.Text.Trim()) != UriHostNameType.Dns)
        {
            MessageBox.Show(this, "Enter a valid site DNS name.", Text);
            return;
        }
        if (!accept.Checked)
        {
            MessageBox.Show(this, "Please read and accept the SQL Server Express license terms.", Text);
            return;
        }
        if (selected.Thumbprint.Length == 0 && (remote.Checked || !host.Text.Trim().Equals("localhost", StringComparison.OrdinalIgnoreCase)))
        {
            MessageBox.Show(this, "Choose an HTTPS certificate for remote access or a non-localhost DNS name.", Text);
            return;
        }
        if (selected.Thumbprint.Length != 0 && !ValidateCertificate(selected.Thumbprint, host.Text.Trim()))
            return;
        var script = Path.Combine(AppContext.BaseDirectory, "Install-WindgrassBPA.ps1");
        if (!File.Exists(script))
        {
            MessageBox.Show(this, "The installation bundle is incomplete: Install-WindgrassBPA.ps1 is missing.", Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        running = true;
        install.Enabled = false;
        uninstall.Enabled = false;
        openSite.Enabled = false;
        site.Enabled = host.Enabled = port.Enabled = certificate.Enabled = remote.Enabled = accept.Enabled = serviceAccount.Enabled = servicePassword.Enabled = false;
        directory.Parent!.Enabled = false;
        log.Clear();
        var scheme = selected.Thumbprint.Length == 0 ? "http" : "https";
        var targetUrl = $"{scheme}://{host.Text.Trim()}:{port.Value}/";
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
                     "-SiteName", site.Text.Trim(), "-HostName", host.Text.Trim(), "-Port", port.Value.ToString(),
                     "-InstallPath", directory.Text.Trim(), "-AcceptSqlLicense" })
            start.ArgumentList.Add(argument);
        if (selected.Thumbprint.Length != 0)
        {
            start.ArgumentList.Add("-CertificateThumbprint");
            start.ArgumentList.Add(selected.Thumbprint);
        }
        if (remote.Checked) start.ArgumentList.Add("-AllowRemote");
        if (serviceAccount.Text.Trim().Length != 0)
        {
            start.ArgumentList.Add("-ServiceAccount");
            start.ArgumentList.Add(serviceAccount.Text.Trim());
            start.Environment["WINDGRASSBPA_SERVICE_PASSWORD"] = servicePassword.Text;
        }

        try
        {
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start the installation process.");
            var output = ReadLinesAsync(process.StandardOutput);
            var errors = ReadLinesAsync(process.StandardError);
            await process.WaitForExitAsync();
            await Task.WhenAll(output, errors);
            if (process.ExitCode == 0)
            {
                log.AppendText("Installation completed and verified." + Environment.NewLine);
                installedUrl = targetUrl;
                openSite.Enabled = true;
            }
            else
                log.AppendText($"Installation failed (exit code {process.ExitCode}). Review the output above; existing resources were not automatically removed.{Environment.NewLine}");
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            log.AppendText($"Installation could not run: {ex.Message}{Environment.NewLine}");
        }
        finally
        {
            running = false;
            install.Enabled = true;
            uninstall.Enabled = true;
            site.Enabled = host.Enabled = port.Enabled = certificate.Enabled = remote.Enabled = accept.Enabled = serviceAccount.Enabled = servicePassword.Enabled = true;
            directory.Parent!.Enabled = true;
        }
    }

    private async Task UninstallAsync()
    {
        var siteName = site.Text.Trim();
        var installPath = directory.Text.Trim();
        if (!System.Text.RegularExpressions.Regex.IsMatch(siteName, "^[A-Za-z0-9._-]{1,60}$"))
        {
            MessageBox.Show(this, "Enter the IIS site name used by this WindgrassBPA installation.", Text);
            return;
        }
        if (string.IsNullOrWhiteSpace(installPath))
        {
            MessageBox.Show(this, "Enter the installation directory used by this WindgrassBPA installation.", Text);
            return;
        }

        var confirmation = MessageBox.Show(
            this,
            $"This permanently removes IIS site '{siteName}', its application files, the discovery service, and the local group '{siteName} Setup Administrators'.\r\n\r\nIt also permanently deletes the WindgrassBPA database and its data. SQL Server, .NET, PowerShell, IIS and RSAT remain installed.\r\n\r\nContinue?",
            Text,
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2);
        if (confirmation != DialogResult.Yes)
        {
            return;
        }

        var script = Path.Combine(AppContext.BaseDirectory, "Uninstall-WindgrassBPA.ps1");
        if (!File.Exists(script))
        {
            MessageBox.Show(this, "The installation bundle is incomplete: Uninstall-WindgrassBPA.ps1 is missing.", Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        running = true;
        install.Enabled = uninstall.Enabled = false;
        openSite.Enabled = false;
        site.Enabled = host.Enabled = port.Enabled = certificate.Enabled = remote.Enabled = accept.Enabled = serviceAccount.Enabled = servicePassword.Enabled = false;
        directory.Parent!.Enabled = false;
        log.Clear();
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
                     "-SiteName", siteName, "-InstallPath", installPath })
            start.ArgumentList.Add(argument);

        try
        {
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start the uninstallation process.");
            var output = ReadLinesAsync(process.StandardOutput);
            var errors = ReadLinesAsync(process.StandardError);
            await process.WaitForExitAsync();
            await Task.WhenAll(output, errors);
            if (process.ExitCode == 0)
            {
                log.AppendText("Uninstallation completed. SQL Server and installed Windows features were retained." + Environment.NewLine);
                installedUrl = null;
            }
            else
            {
                log.AppendText($"Uninstallation failed (exit code {process.ExitCode}). Review the output above; remaining resources were not automatically removed.{Environment.NewLine}");
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            log.AppendText($"Uninstallation could not run: {ex.Message}{Environment.NewLine}");
        }
        finally
        {
            running = false;
            install.Enabled = uninstall.Enabled = true;
            site.Enabled = host.Enabled = port.Enabled = certificate.Enabled = remote.Enabled = accept.Enabled = serviceAccount.Enabled = servicePassword.Enabled = true;
            directory.Parent!.Enabled = true;
        }
    }

    private bool ValidateCertificate(string thumbprint, string hostname)
    {
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (matches.Count != 1 || !matches[0].HasPrivateKey || !matches[0].MatchesHostname(hostname))
            {
                MessageBox.Show(this, "The selected certificate must have a private key and match the site DNS name.", Text);
                return false;
            }
            using var chain = new X509Chain();
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            if (!chain.Build(matches[0]))
            {
                var details = string.Join("; ", chain.ChainStatus.Select(status => status.StatusInformation.Trim()));
                MessageBox.Show(this, $"The selected HTTPS certificate is not trusted for server authentication on this computer: {details}", Text);
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            MessageBox.Show(this, $"Could not validate the HTTPS certificate: {ex.Message}", Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
    }

    private async Task ReadLinesAsync(StreamReader reader)
    {
        string? line;
        while ((line = await reader.ReadLineAsync()) is not null)
        {
            if (line.StartsWith(WaitingPrefix, StringComparison.Ordinal) && lastLineWasWaiting)
            {
                // Rewrite the previous "Still waiting" line instead of adding another.
                var start = log.GetFirstCharIndexFromLine(Math.Max(0, log.GetLineFromCharIndex(log.TextLength) - 1));
                log.Select(start, log.TextLength - start);
                log.SelectedText = line + Environment.NewLine;
            }
            else
                log.AppendText(line + Environment.NewLine);
            lastLineWasWaiting = line.StartsWith(WaitingPrefix, StringComparison.Ordinal);
        }
    }

    private const string WaitingPrefix = "Still waiting for ";
    private bool lastLineWasWaiting;

    private sealed record CertificateChoice(string Thumbprint, string Label)
    {
        public override string ToString() => Label;
    }
}
