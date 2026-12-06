using System.Drawing;
using System.ServiceProcess;
using WindgrassBPA.Monitor;

Check(ServiceControllerStatus.Running, "stop", "stop,wait:Stopped", ServiceControllerStatus.Stopped);
Check(ServiceControllerStatus.Stopped, "start", "start,wait:Running", ServiceControllerStatus.Running);
Check(ServiceControllerStatus.Running, "restart", "stop,wait:Stopped,start,wait:Running", ServiceControllerStatus.Running);
Check(ServiceControllerStatus.StopPending, "stop", "wait:Stopped", ServiceControllerStatus.Stopped);
Check(ServiceControllerStatus.StartPending, "start", "wait:Running", ServiceControllerStatus.Running);
var invalid = new FakeService(ServiceControllerStatus.Running);
try { ServiceActions.Execute(invalid, "delete"); throw new Exception("Invalid action accepted."); }
catch (ArgumentException) { }
if (invalid.Calls.Count != 0) throw new Exception("Invalid action changed the service.");
var failing = new FakeService(ServiceControllerStatus.Running) { FailStop = true };
try { ServiceActions.Execute(failing, "restart"); throw new Exception("Failed stop was ignored."); }
catch (InvalidOperationException) { }
if (string.Join(",", failing.Calls) != "stop") throw new Exception("Restart continued after a stop failure.");
if (ServiceActions.StatusColor(ServiceControllerStatus.Running) != Color.ForestGreen ||
    ServiceActions.StatusColor(ServiceControllerStatus.Stopped) != Color.Firebrick ||
    ServiceActions.StatusColor(ServiceControllerStatus.StartPending) != Color.Firebrick)
    throw new Exception("Service status colors are incorrect.");
if (Environment.GetEnvironmentVariable("WindgrassBPA_TEST_SERVICE_STATUS") == "1")
{
    using var service = new WindowsServiceControl(WindgrassBPA.Monitor.Program.ServiceName);
    var status = service.Status;
    Console.WriteLine($"Discovery service status: {status}; indicator: {ServiceActions.StatusColor(status).Name}.");
}
Console.WriteLine("Passed service actions, pending states, invalid actions, and status colors.");

static void Check(ServiceControllerStatus initial, string action, string expected, ServiceControllerStatus final)
{
    var service = new FakeService(initial);
    ServiceActions.Execute(service, action);
    if (string.Join(",", service.Calls) != expected || service.Status != final)
        throw new Exception($"Unexpected {action} sequence from {initial}.");
}

sealed class FakeService(ServiceControllerStatus initial) : IServiceControl
{
    public ServiceControllerStatus Status { get; private set; } = initial;
    public List<string> Calls { get; } = [];
    public bool FailStop { get; init; }
    public void Start() { Calls.Add("start"); Status = ServiceControllerStatus.StartPending; }
    public void Stop()
    {
        Calls.Add("stop");
        if (FailStop) throw new InvalidOperationException("Simulated failure.");
        Status = ServiceControllerStatus.StopPending;
    }
    public void WaitForStatus(ServiceControllerStatus status, TimeSpan timeout)
    {
        if (timeout != TimeSpan.FromSeconds(60)) throw new Exception("Unexpected timeout.");
        Calls.Add($"wait:{status}");
        Status = status;
    }
}
