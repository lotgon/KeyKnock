using System.Diagnostics;
using System.Runtime.InteropServices;

namespace KeyKnock;

/// <summary>Runs bao.exe as a child process and starts it again if it dies. It can not outlive KeyKnock.</summary>
public sealed class BaoServer(DataFolder data, Settings settings, string sealKey, string hookSecret) : IAsyncDisposable
{
    const string SealVariable = "KEYKNOCK_SEAL_KEY", HookVariable = "KEYKNOCK_HOOK_SECRET";

    readonly CancellationTokenSource _stop = new();
    readonly Job _job = new();
    readonly Lock _logLock = new();
    volatile Process? _process;
    volatile bool _restarting;
    Task? _watch;

    /// <summary>The process ended without being asked to; it is being started again.</summary>
    public event Action<int>? Crashed;

    public void Start()
    {
        WriteConfig();
        Launch();
        _watch = Watch();
    }

    /// <summary>Ends a process that does not answer any more; it is started again like one that died.</summary>
    public void Restart()
    {
        _restarting = true;
        try { _process?.Kill(); } catch (InvalidOperationException) { } // it has just ended
    }

    /// <summary>KeyKnock must never send a password to an OpenBao it did not start. While ours is down, anybody can take its port.</summary>
    /// <exception cref="HttpRequestException">As if there was no connection.</exception>
    public void Check()
    {
        if (!CallerProgram.Listens(ProcessId, settings.Port))
            throw new HttpRequestException($"KeyKnock's OpenBao does not answer at port {settings.Port}: it is being started, or another program has the port.");
    }

    /// <summary>The process that runs now.</summary>
    public int ProcessId => _process?.Id ?? 0;

    void WriteConfig()
    {
        Directory.CreateDirectory(data.BaoData);
        // The seal key and the hook secret are passed in the environment, they are not in the file.
        File.WriteAllText(data.BaoConfig, $$"""
            ui = true
            disable_mlock = true
            api_addr = "http://127.0.0.1:{{settings.Port}}"
            cluster_addr = "http://127.0.0.1:{{settings.Port + 1}}"

            listener "tcp" {
              address = "127.0.0.1:{{settings.Port}}"
              tls_disable = true
              disable_unauthed_generate_root_endpoints = true
            }

            # After five wrong passwords OpenBao would refuse the right one too, for 15 minutes. The passwords are random and long,
            # so this protects nothing, and any program could lock KeyKnock out.
            user_lockout "userpass" {
              disable_lockout = true
            }

            storage "raft" {
              path = "{{data.BaoData.Replace('\\', '/')}}"
              node_id = "keyknock"
            }

            seal "static" {
              current_key_id = "keyknock-1"
              current_key = "env://{{SealVariable}}"
            }

            # The only audit device: when KeyKnock does not answer, OpenBao refuses every request.
            audit "http" "keyknock" {
              description = "KeyKnock"
              options {
                uri = "http://127.0.0.1:{{settings.HookPort}}/audit"
                headers = "{\"X-KeyKnock-Hook\":[\"env://{{HookVariable}}\"]}"
                hmac_accessor = "false"
              }
            }
            """);
    }

    void Launch()
    {
        var start = new ProcessStartInfo(settings.BaoPath)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        start.ArgumentList.Add("server");
        start.ArgumentList.Add("-config=" + data.BaoConfig);
        start.Environment[SealVariable] = sealKey;
        start.Environment[HookVariable] = hookSecret;
        // On Windows OpenBao's database file starts at 32 KB and doubles, and OpenBao can hang forever when it does: see aidoc/openbao-notes.md.
        // So it gets a size at once that a store of passwords does not outgrow.
        start.Environment["BAO_RAFT_INITIAL_MMAP_SIZE"] = (64 << 20).ToString();
        if (File.Exists(data.LogFile) && new FileInfo(data.LogFile).Length > 5_000_000) File.Move(data.LogFile, data.LogFile + ".old", true);
        var p = new Process { StartInfo = start };
        p.OutputDataReceived += (_, e) => Log(e.Data);
        p.ErrorDataReceived += (_, e) => Log(e.Data);
        p.Start();
        KeyKnock.Log.Info($"OpenBao started: {settings.BaoPath}, process {p.Id}, port {settings.Port}");
        _job.Add(p);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        _process = p;
    }

    void Log(string? line)
    {
        if (line == null) return;
        try { lock (_logLock) File.AppendAllText(data.LogFile, line + Environment.NewLine); } catch (IOException) { }
    }

    async Task Watch()
    {
        var pause = TimeSpan.FromSeconds(1);
        while (true)
        {
            var started = DateTime.UtcNow;
            try { await _process!.WaitForExitAsync(_stop.Token); } catch (OperationCanceledException) { return; }
            if (_restarting) _restarting = false;
            else
            {
                KeyKnock.Log.Warn($"OpenBao exited by itself with code {_process.ExitCode}; its output is in {data.LogFile}");
                Crashed?.Invoke(_process.ExitCode);
            }
            if (DateTime.UtcNow - started > TimeSpan.FromMinutes(1)) pause = TimeSpan.FromSeconds(1);
            while (true)
            {
                try { await Task.Delay(pause, _stop.Token); } catch (OperationCanceledException) { return; }
                pause = TimeSpan.FromSeconds(Math.Min(60, pause.TotalSeconds * 2));
                try { Launch(); break; }
                catch (Exception e) { Log("KeyKnock can not start OpenBao: " + e.Message); KeyKnock.Log.Error("Could not start OpenBao again", e); }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _stop.Cancel();
        if (_watch != null) await _watch;
        if (_process is { HasExited: false } p)
        {
            p.Kill();
            await p.WaitForExitAsync();
        }
        _job.Dispose();
    }

    /// <summary>A Windows job object that ends its processes together with us, even after a crash of KeyKnock.</summary>
    sealed partial class Job : IDisposable
    {
        readonly nint _handle = CreateJobObjectW(0, null);

        public Job()
        {
            var info = new ExtendedLimits { Basic = { LimitFlags = 0x2000 /* KILL_ON_JOB_CLOSE */ } };
            if (_handle == 0 || !SetInformationJobObject(_handle, 9, ref info, Marshal.SizeOf<ExtendedLimits>()))
                throw new System.ComponentModel.Win32Exception();
        }

        public void Add(Process p)
        {
            if (!AssignProcessToJobObject(_handle, p.Handle)) throw new System.ComponentModel.Win32Exception();
        }

        public void Dispose() => CloseHandle(_handle);

        [StructLayout(LayoutKind.Sequential)]
        struct BasicLimits
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public nuint MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public nuint Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct ExtendedLimits
        {
            public BasicLimits Basic;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public nuint ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern nint CreateJobObjectW(nint security, string? name);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(nint job, int kind, ref ExtendedLimits info, int size);
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(nint job, nint process);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(nint handle);
    }
}
