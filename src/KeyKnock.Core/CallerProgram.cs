using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace KeyKnock;

/// <summary>Who really asks, seen by KeyKnock in the list of processes and not told by the program.</summary>
/// <param name="App">The program a permission is for: "claude.exe (signed by Anthropic, PBC)", or the full path of a file without a valid signature. Empty: unknown.</param>
/// <param name="Chain">The process that owns the connection and those that started it: "kk &lt; bash &lt; claude".</param>
/// <param name="GoBetween">Only shells and interpreters were seen, so what started them is not known.</param>
public sealed record Caller(string App, string Chain, bool GoBetween = false)
{
    public static readonly Caller Unknown = new("", "");
}

/// <summary>Finds the program on this computer that owns a TCP connection, by the two ends of it.</summary>
public static partial class CallerProgram
{
    // with a version in the name: python3.12, node20
    [GeneratedRegex(@"^(python|pypy|node|ruby|perl|php|java)[\d.]*w?\z", RegexOptions.IgnoreCase)] private static partial Regex Interpreter();

    sealed record Seen(string Name, string? Path);

    // They run something for somebody else, so a permission for one of them would be a permission for everybody.
    static readonly HashSet<string> GoBetweens = new(StringComparer.OrdinalIgnoreCase)
    {
        "kk", "cmd", "powershell", "pwsh", "bash", "sh", "zsh", "dash", "fish", "nu", "py", "uv", "uvx",
        "bun", "deno", "dotnet", "wsl", "git", "git-bash", "git-cmd", "make", "curl", "env", "xargs", "timeout",
        // terminals, and editors with a terminal and extensions
        "WindowsTerminal", "wt", "OpenConsole", "conhost", "mintty", "alacritty", "wezterm", "wezterm-gui", "ConEmu", "ConEmu64", "ConEmuC", "ConEmuC64", "Tabby", "Hyper",
        "Code", "Code - Insiders", "VSCodium", "Cursor", "Windsurf", "devenv", "rider64", "idea64", "pycharm64", "webstorm64", "goland64", "clion64", "phpstorm64", "sublime_text", "zed",
    };
    // Windows itself: what stands above them did not ask for anything.
    static readonly HashSet<string> Roots = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "services", "svchost", "sihost", "taskhostw", "userinit", "winlogon", "wininit", "csrss", "smss", "System",
    };

    /// <param name="client">The caller's end of the connection.</param>
    /// <param name="server">The other end, a port of this computer.</param>
    public static Caller Find(IPEndPoint? client, int server)
    {
        var pid = Pid(client, server);
        return pid > 0 ? Describe(Chain(pid)) : Caller.Unknown;
    }

    static Caller Describe(List<Seen> chain)
    {
        if (chain.Count == 0) return Caller.Unknown;
        var app = chain.Find(p => !IsGoBetween(p.Name, p.Path));
        var names = new List<string>();
        foreach (var p in chain) if (names.Count == 0 || !names[^1].Equals(p.Name, StringComparison.OrdinalIgnoreCase)) names.Add(p.Name);
        // a file KeyKnock may not look at (a program with more rights) has a name only, and a name is not enough for a permission
        return new((app ?? chain[^1]).Path is { } path ? Identity(path) : "", string.Join(" < ", names), app == null);
    }

    // the programs that come with Git, and not a project in a folder "git"
    [GeneratedRegex(@"\\(git|portablegit|scoop\\apps\\git\\[^\\]+)\\((cmd|bin)\\[^\\]+|(usr|mingw32|mingw64|clangarm64)\\(bin|lib|libexec)\\.+)\z", RegexOptions.IgnoreCase)] private static partial Regex OfGit();
    // the folders of Windows itself; anybody can write to C:\Windows\Temp
    [GeneratedRegex(@"^\\([^\\]+|(system32|syswow64|systemapps|winsxs|microsoft\.net)\\.+)\z", RegexOptions.IgnoreCase)] private static partial Regex OfWindows();

    public static bool IsGoBetween(string name, string? path) => GoBetweens.Contains(name) || Interpreter().IsMatch(name) || path != null && (OfGit().IsMatch(path) ||
        Environment.GetFolderPath(Environment.SpecialFolder.Windows) is var windows && path.StartsWith(windows, StringComparison.OrdinalIgnoreCase) && OfWindows().IsMatch(path[windows.Length..]));

    /// <summary>The process and those that started it, the nearest first, as far as they still run.</summary>
    static List<Seen> Chain(int pid)
    {
        var chain = new List<Seen>();
        var childStart = long.MaxValue;
        while (pid > 0 && chain.Count < 20)
        {
            var process = OpenProcess(0x1000 /* query limited information */, false, pid);
            if (process == 0) break;
            try
            {
                // a parent that ended may have left its number to a stranger, who started later than the child
                if (!GetProcessTimes(process, out var start, out var ended, out _, out _) || start > childStart) break;
                childStart = start;
                var path = PathOf(process);
                var name = path != null ? Path.GetFileNameWithoutExtension(path) : "?";
                if (Roots.Contains(name) && chain.Count > 0) break;
                // Git Bash leaves such links behind: ended, only their number is still held
                if (path != null || ended == 0) chain.Add(new(name, path));
                var info = new nint[6];
                if (NtQueryInformationProcess(process, 0 /* basic */, info, 6 * nint.Size, out _) != 0) break;
                pid = (int)info[5]; // InheritedFromUniqueProcessId
            }
            finally { CloseHandle(process); }
        }
        return chain;
    }

    static string? PathOf(nint process)
    {
        var text = new StringBuilder(4096);
        var length = text.Capacity;
        return QueryFullProcessImageName(process, 0, text, ref length) ? text.ToString() : null;
    }

    // Path, size and time → identity. Checking a signature reads the whole file.
    static readonly ConcurrentDictionary<(string, long, DateTime), Lazy<string>> Identities = new();

    /// <summary>The signer instead of the path where there is one: the path of a program that updates itself changes with every version.</summary>
    public static string Identity(string path)
    {
        try
        {
            var file = new FileInfo(path);
            return Identities.GetOrAdd((path.ToLowerInvariant(), file.Length, file.LastWriteTimeUtc), _ => new(() => Signer(path) is { } s ? $"{Path.GetFileName(path)} (signed by {s})" : path)).Value;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return path; }
    }

    /// <summary>The name in the certificate of a valid Authenticode signature inside the file, or null.</summary>
    static string? Signer(string path)
    {
        var file = new TrustFile { Size = Marshal.SizeOf<TrustFile>(), Path = path };
        var filePointer = Marshal.AllocHGlobal(file.Size);
        Marshal.StructureToPtr(file, filePointer, false);
        // no window, no look at revocation lists (that goes to the network), a file, keep the result
        var trust = new TrustData { Size = Marshal.SizeOf<TrustData>(), Ui = 2, Revocation = 0, Choice = 1, File = filePointer, State = 1, Flags = 0x1000 /* cache only */ };
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        try
        {
            if (WinVerifyTrust(-1, action, ref trust) != 0) return null;
            var signer = WTHelperGetProvSignerFromChain(WTHelperProvDataFromStateData(trust.StateData), 0, false, 0);
            var certificate = signer == 0 ? 0 : WTHelperGetProvCertFromChain(signer, 0);
            if (certificate == 0) return null;
            // CRYPT_PROVIDER_CERT: a size, then the pointer to the certificate
            using var c = new X509Certificate2(Marshal.ReadIntPtr(certificate, nint.Size));
            return c.GetNameInfo(X509NameType.SimpleName, false) is { Length: > 0 } name ? name : null;
        }
        finally
        {
            trust.State = 2; // close
            _ = WinVerifyTrust(-1, action, ref trust);
            Marshal.DestroyStructure<TrustFile>(filePointer);
            Marshal.FreeHGlobal(filePointer);
        }
    }

    /// <summary>
    /// The process at the client's end of a connection to a port of this computer, or 0. Both addresses count: another program
    /// can use the same port number at 127.0.0.2.
    /// </summary>
    public static int Pid(IPEndPoint? client, int server)
    {
        if (client == null) return 0;
        if (client.Address.IsIPv4MappedToIPv6) client = new(client.Address.MapToIPv4(), client.Port); // the same connection in another notation
        var here = new IPEndPoint(IPAddress.Loopback, server);
        var pids = TcpTable().Where(r => r.Local.Equals(client) && r.Remote.Equals(here) && r.Pid > 0).Select(r => r.Pid).Distinct().ToList();
        return pids.Count == 1 ? pids[0] : 0;
    }

    /// <summary>Whether this process, and no other one, takes the connections to 127.0.0.1 at this port.</summary>
    public static bool Listens(int pid, int port) => Listeners(port) is { Count: > 0 } all && all.All(p => p == pid);

    /// <summary>
    /// The processes that wait for connections to 127.0.0.1 at this port. Somebody else may have the same port at other addresses,
    /// also at 0.0.0.0: Windows prefers the exact one.
    /// </summary>
    public static List<int> Listeners(int port) =>
        [.. TcpTable().Where(r => r.State == 2 /* listen */ && r.Local.Equals(new IPEndPoint(IPAddress.Loopback, port))).Select(r => r.Pid)];

    static List<(int State, IPEndPoint Local, IPEndPoint Remote, int Pid)> TcpTable()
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
                // MIB_TCPROW_OWNER_PID: state, local address, local port, remote address, remote port, pid
                int Number(int i, int column) => Marshal.ReadInt32(buffer, 4 + i * row + 4 * column);
                IPEndPoint End(int i, int column) => new((uint)Number(i, column), (ushort)IPAddress.NetworkToHostOrder((short)Number(i, column + 1)));
                return [.. Enumerable.Range(0, Marshal.ReadInt32(buffer)).Select(i => (Number(i, 0), End(i, 1), End(i, 3), Number(i, 5)))];
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        return [];
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TrustFile { public int Size; public string Path; public nint Handle, Subject; }

    [StructLayout(LayoutKind.Sequential)]
    struct TrustData
    {
        public int Size; public nint Policy, Sip; public int Ui, Revocation, Choice; public nint File; public int State;
        public nint StateData, Url; public int Flags, Context; public nint SignatureSettings;
    }

    [DllImport("wintrust.dll")] static extern int WinVerifyTrust(nint window, in Guid action, ref TrustData data);
    [DllImport("wintrust.dll")] static extern nint WTHelperProvDataFromStateData(nint state);
    [DllImport("wintrust.dll")] static extern nint WTHelperGetProvSignerFromChain(nint data, int signer, bool counter, int counterSigner);
    [DllImport("wintrust.dll")] static extern nint WTHelperGetProvCertFromChain(nint signer, int certificate);
    [DllImport("kernel32.dll")] static extern nint OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(nint handle);
    [DllImport("kernel32.dll")] static extern bool GetProcessTimes(nint process, out long start, out long end, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(nint process, int flags, StringBuilder text, ref int length);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(nint process, int kind, [Out] nint[] info, int size, out int returned);
    [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(nint table, ref int size, bool sort, int family, int kind, uint reserved);
}
