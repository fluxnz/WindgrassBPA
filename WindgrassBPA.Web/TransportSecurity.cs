using System.Net;

namespace WindgrassBPA.Web;

public static class TransportSecurity
{
    public static bool IsAllowed(HttpContext context, bool loopbackOnly = false) =>
        (!loopbackOnly && context.Request.IsHttps) ||
        (IsLoopback(context.Connection.LocalIpAddress) && IsLoopback(context.Connection.RemoteIpAddress));

    private static bool IsLoopback(IPAddress? address) => address is not null &&
        IPAddress.IsLoopback(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);
}
