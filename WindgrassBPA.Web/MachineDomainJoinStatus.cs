using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using WindgrassBPA.Core.Validation;

namespace WindgrassBPA.Web;

public enum DomainJoinState
{
    Joined,
    NotJoined,
    Unknown
}

public sealed class MachineDomainJoinStatus
{
    private readonly Lazy<DomainJoinState> state;

    public MachineDomainJoinStatus(ILogger<MachineDomainJoinStatus> logger)
    {
        state = new Lazy<DomainJoinState>(() => Detect(logger));
    }

    public DomainJoinState State => state.Value;

    public string? GetDomainName()
    {
        if (!OperatingSystem.IsWindows() || State != DomainJoinState.Joined)
            return null;
        var result = DsGetDcName(null, null, IntPtr.Zero, null, 0x40000010, out var buffer);
        if (result != 0)
            throw new InvalidOperationException("The computer's Active Directory DNS domain could not be determined.", new Win32Exception(result));
        try
        {
            var info = Marshal.PtrToStructure<DomainControllerInfo>(buffer);
            if (!DnsDomainName.IsValid(info.DomainName))
                throw new InvalidOperationException("Windows returned an invalid Active Directory DNS domain.");
            return info.DomainName!.Trim().TrimEnd('.').ToLowerInvariant();
        }
        finally
        {
            if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
        }
    }

    private static DomainJoinState Detect(ILogger<MachineDomainJoinStatus> logger)
    {
        if (!OperatingSystem.IsWindows())
        {
            logger.LogWarning("Domain membership detection is only available on Windows.");
            return DomainJoinState.Unknown;
        }

        return DetectOnWindows(logger);
    }

    [SupportedOSPlatform("windows")]
    private static DomainJoinState DetectOnWindows(ILogger<MachineDomainJoinStatus> logger)
    {
        var result = NetGetJoinInformation(null, out var nameBuffer, out var joinStatus);
        if (result != 0)
        {
            var exception = new Win32Exception(result);
            logger.LogWarning(exception, "Could not determine whether this machine is domain-joined.");
            return DomainJoinState.Unknown;
        }

        try
        {
            return joinStatus switch
            {
                NativeJoinStatus.Domain => DomainJoinState.Joined,
                NativeJoinStatus.Unjoined or NativeJoinStatus.Workgroup => DomainJoinState.NotJoined,
                _ => DomainJoinState.Unknown
            };
        }
        finally
        {
            if (nameBuffer != IntPtr.Zero)
            {
                var freeResult = NetApiBufferFree(nameBuffer);
                if (freeResult != 0)
                {
                    logger.LogWarning(
                        "Could not release the Windows domain-status buffer (error {ErrorCode}).",
                        freeResult);
                }
            }
        }
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NetGetJoinInformation(
        string? server,
        out IntPtr nameBuffer,
        out NativeJoinStatus joinStatus);

    [DllImport("netapi32.dll", ExactSpelling = true)]
    private static extern int NetApiBufferFree(IntPtr buffer);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "DsGetDcNameW")]
    private static extern int DsGetDcName(string? computerName, string? domainName, IntPtr domainGuid,
        string? siteName, uint flags, out IntPtr domainControllerInfo);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DomainControllerInfo
    {
        public IntPtr DomainControllerName;
        public IntPtr DomainControllerAddress;
        public uint DomainControllerAddressType;
        public Guid DomainGuid;
        [MarshalAs(UnmanagedType.LPWStr)] public string? DomainName;
        public IntPtr DnsForestName;
        public uint Flags;
        public IntPtr DcSiteName;
        public IntPtr ClientSiteName;
    }

    private enum NativeJoinStatus
    {
        Unknown,
        Unjoined,
        Workgroup,
        Domain
    }
}
