using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace WindgrassBPA.Monitor;

internal static class Program
{
    internal const string ServiceName = "WindgrassBPADiscovery";

    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (args.Length == 2 && args[0] == "--control")
            return ControlService(args[1]);
        if (args.Length != 0)
        {
            MessageBox.Show("Unsupported command line.", "WindgrassBPA Service Monitor", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }

        using var mutex = new Mutex(true, @"Local\WindgrassBPA.ServiceMonitor", out var created);
        if (!created) return 0;
        Application.Run(new MonitorContext());
        return 0;
    }

    private static int ControlService(string action)
    {
        try
        {
            using var service = new WindowsServiceControl(ServiceName);
            ServiceActions.Execute(service, action);
            return 0;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or
            System.ServiceProcess.TimeoutException or ArgumentException)
        {
            MessageBox.Show($"Could not {action} the Windgrass BPA discovery service.\n\n{ex.Message}",
                "WindgrassBPA Service Monitor", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}

internal interface IServiceControl
{
    ServiceControllerStatus Status { get; }
    void Start();
    void Stop();
    void WaitForStatus(ServiceControllerStatus status, TimeSpan timeout);
}

internal sealed class WindowsServiceControl(string name) : IServiceControl, IDisposable
{
    private readonly ServiceController service = new(name);
    public ServiceControllerStatus Status { get { service.Refresh(); return service.Status; } }
    public void Start() => service.Start();
    public void Stop() => service.Stop();
    public void WaitForStatus(ServiceControllerStatus status, TimeSpan timeout) => service.WaitForStatus(status, timeout);
    public void Dispose() => service.Dispose();
}

internal static class ServiceActions
{
    public static void Execute(IServiceControl service, string action)
    {
        if (action is not ("start" or "stop" or "restart"))
            throw new ArgumentException("Unsupported service action.");
        var timeout = TimeSpan.FromSeconds(60);
        if (action is "stop" or "restart")
        {
            var status = service.Status;
            if (status != ServiceControllerStatus.Stopped)
            {
                if (status != ServiceControllerStatus.StopPending) service.Stop();
                service.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
            }
        }
        if (action is "start" or "restart")
        {
            var status = service.Status;
            if (status != ServiceControllerStatus.Running)
            {
                if (status != ServiceControllerStatus.StartPending) service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, timeout);
            }
        }
    }

    public static Color StatusColor(ServiceControllerStatus status) => status switch
    {
        ServiceControllerStatus.Running => Color.ForestGreen,
        _ => Color.Firebrick
    };
}

internal sealed class MonitorContext : ApplicationContext
{
    private readonly NotifyIcon tray;
    private readonly Icon runningIcon = CreateStatusIcon(Color.ForestGreen);
    private readonly Icon stoppedIcon = CreateStatusIcon(Color.Firebrick);
    private readonly ToolStripMenuItem status = new("Checking status...") { Enabled = false };
    private readonly ToolStripMenuItem start = new("Start");
    private readonly ToolStripMenuItem stop = new("Stop");
    private readonly ToolStripMenuItem restart = new("Restart");
    private readonly ToolStripMenuItem exit = new("Exit monitor");
    private readonly System.Windows.Forms.Timer timer = new() { Interval = 3000 };
    private bool busy;

    public MonitorContext()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add(status);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(start);
        menu.Items.Add(stop);
        menu.Items.Add(restart);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exit);
        exit.Click += (_, _) => ExitThread();
        start.Click += async (_, _) => await RunActionAsync("start");
        stop.Click += async (_, _) => await RunActionAsync("stop");
        restart.Click += async (_, _) => await RunActionAsync("restart");
        tray = new NotifyIcon { Text = "WindgrassBPA: checking service", Icon = stoppedIcon, ContextMenuStrip = menu, Visible = true };
        timer.Tick += (_, _) => RefreshStatus();
        RefreshStatus();
        timer.Start();
    }

    private void RefreshStatus()
    {
        try
        {
            using var service = new ServiceController(Program.ServiceName);
            var current = service.Status;
            status.Text = $"Discovery service: {current}";
            tray.Text = $"Windgrass BPA discovery: {current}";
            var color = ServiceActions.StatusColor(current);
            tray.Icon = color == Color.ForestGreen ? runningIcon : stoppedIcon;
            status.ToolTipText = "";
            start.Enabled = !busy && current == ServiceControllerStatus.Stopped;
            stop.Enabled = !busy && current == ServiceControllerStatus.Running;
            restart.Enabled = !busy && current == ServiceControllerStatus.Running;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            status.Text = "Discovery service unavailable";
            status.ToolTipText = ex.Message;
            tray.Text = "Windgrass BPA discovery: unavailable";
            tray.Icon = stoppedIcon;
            start.Enabled = stop.Enabled = restart.Enabled = false;
        }
    }

    private async Task RunActionAsync(string action)
    {
        if (busy) return;
        busy = true;
        exit.Enabled = false;
        RefreshStatus();
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = Application.ExecutablePath,
                Arguments = $"--control {action}",
                UseShellExecute = true,
                Verb = "runas"
            }) ?? throw new InvalidOperationException("The service control process could not be started.");
            await process.WaitForExitAsync();
            if (process.ExitCode != 0)
                MessageBox.Show("The service action did not complete successfully.", "WindgrassBPA Service Monitor",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            MessageBox.Show("Administrator approval was cancelled; the service was not changed.",
                "WindgrassBPA Service Monitor", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            MessageBox.Show($"Could not launch service control: {ex.Message}", "WindgrassBPA Service Monitor",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            busy = false;
            exit.Enabled = true;
            RefreshStatus();
        }
    }

    protected override void ExitThreadCore()
    {
        timer.Stop();
        timer.Dispose();
        tray.Visible = false;
        tray.ContextMenuStrip?.Dispose();
        tray.Dispose();
        runningIcon.Dispose();
        stoppedIcon.Dispose();
        base.ExitThreadCore();
    }

    private static Icon CreateStatusIcon(Color color)
    {
        using var bitmap = new Bitmap(32, 32);
        using var graphics = Graphics.FromImage(bitmap);
        graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        using var brush = new SolidBrush(color);
        using var outline = new Pen(Color.White, 2);
        graphics.FillEllipse(brush, 2, 2, 28, 28);
        graphics.DrawEllipse(outline, 2, 2, 28, 28);
        var handle = bitmap.GetHicon();
        try
        {
            using var icon = Icon.FromHandle(handle);
            return (Icon)icon.Clone();
        }
        finally { DestroyIcon(handle); }
    }

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);
}
