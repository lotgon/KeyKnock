using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace KeyKnock;

/// <summary>Finds the program on this computer that owns a TCP connection, by its local port.</summary>
public static class CallerProgram
{
    public static string Name(int port)
    {
        if (port <= 0) return "";
        try
        {
            var pid = Pid(port);
            if (pid <= 0) return "";
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { return ""; }
    }

    /// <summary>The process id, or 0 when there is no such connection.</summary>
    public static int Pid(int port)
    {
        const int ipv4 = 2, ownerPidAll = 5, row = 24;
        var size = 0;
        GetExtendedTcpTable(0, ref size, false, ipv4, ownerPidAll, 0);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            size += 4096;
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(buffer, ref size, false, ipv4, ownerPidAll, 0) != 0) continue;
                var count = Marshal.ReadInt32(buffer);
                for (var i = 0; i < count; i++)
                {
                    // MIB_TCPROW_OWNER_PID: state, local address, local port, remote address, remote port, pid
                    var at = 4 + i * row;
                    var local = (ushort)IPAddress.NetworkToHostOrder((short)Marshal.ReadInt32(buffer, at + 8));
                    var pid = Marshal.ReadInt32(buffer, at + 20);
                    if (local == port && pid > 0) return pid;
                }
                return 0;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        return 0;
    }

    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(nint table, ref int size, bool sort, int family, int kind, uint reserved);
}
