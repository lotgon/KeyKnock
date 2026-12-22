using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;

namespace KeyKnock;

/// <summary>Whether and how backups run: backup.json in the data folder.</summary>
public sealed record BackupState(string Folder, BackupLock Lock, DateTimeOffset? Last = null, string? LastFile = null, DateTimeOffset? Tried = null, string? Error = null,
    DateTimeOffset? Checked = null)
{
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    static string File(DataFolder data) => Path.Combine(data.Root, "backup.json");

    /// <summary>null: backups are off.</summary>
    public static BackupState? Load(DataFolder data) => System.IO.File.Exists(File(data)) ? JsonSerializer.Deserialize<BackupState>(System.IO.File.ReadAllText(File(data))) : null;

    public void Save(DataFolder data)
    {
        var file = File(data);
        System.IO.File.WriteAllText(file + ".new", JsonSerializer.Serialize(this, Json));
        System.IO.File.Move(file + ".new", file, true);
    }

    /// <summary>The owner has to look at it: the last try failed, or there is no backup for two days.</summary>
    public bool IsProblem(DateTimeOffset now) => Error != null || Last is not { } last || now - last > TimeSpan.FromDays(2);

    public string Text(DateTimeOffset now) => (Last is { } last ? $"Last backup: {Day(last, now)}" : "No backup yet") + (Error != null ? ", then FAILED" : IsProblem(now) ? ", too OLD" : "");

    static string Day(DateTimeOffset t, DateTimeOffset now) =>
        t.LocalDateTime.Date == now.LocalDateTime.Date ? $"today {t.LocalDateTime:HH:mm}" : t.LocalDateTime.Date == now.LocalDateTime.Date.AddDays(-1) ? $"yesterday {t.LocalDateTime:HH:mm}" : $"{t.LocalDateTime:yyyy-MM-dd HH:mm}";
}

/// <summary>Nightly backups of the store, and the check that they can be restored.</summary>
public sealed partial class KeyKnockHost
{
    const int NightHour = 3, KeepDays = 14, KeepWeeks = 8;
    static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1), CheckEvery = TimeSpan.FromDays(7);

    // one backup at a time; closing KeyKnock waits for it, so that no half-made check folder stays
    readonly SemaphoreSlim _backing = new(1, 1);

    /// <summary>null: backups are off.</summary>
    public BackupState? Backup { get; private set; } = BackupState.Load(data);

    /// <summary>The backup status changed. Called on a background thread.</summary>
    public event Action? BackupChanged;

    /// <summary>
    /// Makes the first backup with a new phrase, restores it for a check, and only then switches the nightly backups to it.
    /// Older backups still open with their old phrase.
    /// </summary>
    public async Task SwitchOnBackups(string folder, string phrase, int memoryKb = BackupFile.MemoryKb)
    {
        folder = Path.GetFullPath(folder);
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException($"There is no folder {folder}");
        if ((folder + "\\").StartsWith(data.Root + "\\", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Choose a folder outside KeyKnock's own data folder.");
        var (l, key) = await Task.Run(() => BackupFile.NewLock(phrase, memoryKb));
        await _backing.WaitAsync(_stop.Token);
        try
        {
            var now = DateTimeOffset.Now;
            var names = await Names();
            var (file, bytes) = await WriteBackup(folder, l, key);
            await CheckRestore(bytes, key, names);
            data.SaveSecret("backup", Convert.ToHexString(key));
            Set(new(folder, l, now, file, now, null, now));
            Record(new(now, AccessKind.Admin, AccessEvent.TrayUser, "backups are on: " + folder, "KeyKnock"));
        }
        finally { _backing.Release(); }
    }

    /// <summary>Makes a backup now. A failure is recorded, shown and thrown.</summary>
    public async Task BackupNow(bool check = false)
    {
        await _backing.WaitAsync(_stop.Token);
        try
        {
            var state = Backup ?? throw new InvalidOperationException("Backups are off: choose \"Backups...\" in the menu of KeyKnock's icon.");
            var (before, now) = (state, DateTimeOffset.Now);
            try
            {
                var key = Convert.FromHexString(data.LoadSecret("backup"));
                var names = await Names();
                var (file, bytes) = await WriteBackup(state.Folder, state.Lock, key);
                state = state with { Last = now, LastFile = file, Tried = now, Error = null };
                if (check || state.Checked is not { } last || now - last > CheckEvery)
                {
                    state = state with { Checked = null }; // when the check fails, the next backup is checked again
                    await CheckRestore(bytes, key, names);
                    state = state with { Checked = now };
                }
                Prune(state.Folder, state.Lock.Id, now);
                Set(state);
                Record(new(now, AccessKind.Backup, AccessEvent.TrayUser, Path.GetFileName(file), "KeyKnock"));
            }
            catch (Exception x) when (!_stop.IsCancellationRequested)
            {
                Log.Error("The backup failed", x);
                Set(state with { Last = before.Last, LastFile = before.LastFile, Tried = now, Error = x.Message });
                Record(new(now, AccessKind.BackupFailed, AccessEvent.TrayUser, AccessEvent.Clean(x.Message), "KeyKnock"));
                Problem?.Invoke("The backup failed: " + x.Message);
                throw;
            }
        }
        finally { _backing.Release(); }
    }

    void Set(BackupState state)
    {
        state.Save(data);
        Backup = state;
        BackupChanged?.Invoke();
    }

    /// <summary>A backup is due when the last one is older than the last night, also when the computer was off at night.</summary>
    public static bool IsDue(BackupState state, DateTimeOffset now)
    {
        var night = now.LocalDateTime.Date.AddHours(NightHour);
        if (night > now.LocalDateTime) night = night.AddDays(-1);
        if (state.Last is { } last && last.LocalDateTime >= night) return false;
        return state.Error == null || state.Tried is not { } tried || now - tried >= RetryAfter;
    }

    async Task RunBackups(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromMinutes(1), ct);
                if (Backup is { } state && _ready && !NeedsUpdate && IsDue(state, DateTimeOffset.Now))
                    try { await BackupNow(); } catch (Exception) when (!ct.IsCancellationRequested) { } // shown already
                BackupChanged?.Invoke(); // "today" becomes "yesterday", and a backup becomes too old
            }
        }
        catch (OperationCanceledException) { }
    }

    async Task<(string File, byte[] Bytes)> WriteBackup(string folder, BackupLock l, byte[] key)
    {
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException($"There is no folder {folder}");
        var snapshot = await Tray(bao => bao.Download("sys/storage/raft/snapshot", _stop.Token));
        var keys = data.Secrets().Where(n => n is not ("backup" or "owner-session")).ToDictionary(n => n, data.LoadSecret);
        var bytes = BackupFile.Write(l, key, new(DateTimeOffset.Now, snapshot, keys, settings, JsonSerializer.Serialize(Setup.Clients(data))));

        // a name that is there completely or not at all, and read again before it counts
        var file = Path.Combine(folder, $"keyknock-{l.Id}-{DateTime.Now:yyyy-MM-dd-HHmmss}.kkbackup");
        var part = file + ".part";
        try
        {
            await using (var f = new FileStream(part, FileMode.Create, FileAccess.Write))
            {
                await f.WriteAsync(bytes, _stop.Token);
                f.Flush(flushToDisk: true);
            }
            if (!(await File.ReadAllBytesAsync(part, _stop.Token)).AsSpan().SequenceEqual(bytes)) throw new IOException($"{part} was not written correctly");
            File.Move(part, file, true);
        }
        catch { try { File.Delete(part); } catch (IOException) { } throw; }
        Log.Info($"Backup written: {file}, {bytes.Length} bytes");
        return (file, bytes);
    }

    // The restored copy reports to this KeyKnock, because the address of the hook is part of the store and OpenBao
    // refuses another one. Its reports carry this secret; null while no check runs.
    volatile string? _copySecret;

    /// <summary>The copy holds every secret, so its hook lets names through and nothing else. The root token is for this process only.</summary>
    static bool MayCopy(AccessEvent e) => e.Verdict == Verdict.Pass || e.Verdict == Verdict.Root && CallerProgram.Pid(e.RemotePort) == Environment.ProcessId;

    /// <summary>Restores the backup into a temporary store and looks for the names of all records and fields in it. Reads no value.</summary>
    /// <param name="names">What the live store held before the snapshot.</param>
    async Task CheckRestore(byte[] bytes, byte[] key, HashSet<string> names)
    {
        var folder = new DataFolder(Path.Combine(data.Root, "restore-check"));
        if (Directory.Exists(folder.Root)) Directory.Delete(folder.Root, true);
        try
        {
            var content = BackupFile.Read(bytes, key);
            var other = new Settings { Port = Setup.FreePort(), HookPort = settings.HookPort, BaoPath = settings.BaoPath };
            folder.Create();
            folder.SaveSecret("seal", content.Keys["seal"]);
            _copySecret = DataFolder.NewPassword();
            await using var server = new BaoServer(folder, other, _copySecret);
            server.Start();
            using var bao = new BaoClient(other.Address);
            await Setup.LoadSnapshot(bao, content, _stop.Token);
            var restored = await Names(bao, content.Keys["client-" + Setup.DefaultClient]);
            if (names.Except(restored).ToList() is { Count: > 0 } missing) throw new InvalidDataException($"The restored backup lacks {missing.Count} of {names.Count} fields.");
            Log.Info($"The backup was restored for a check: {restored.Count} fields");
        }
        finally
        {
            _copySecret = null;
            for (var i = 0; i < 25 && Directory.Exists(folder.Root); i++)
                try { Directory.Delete(folder.Root, true); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { await Task.Delay(200); }
        }
    }

    async Task<HashSet<string>> Names()
    {
        using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "check of the backup" };
        return await Names(bao, data.LoadSecret("client-" + Setup.DefaultClient));
    }

    static async Task<HashSet<string>> Names(BaoClient bao, string password)
    {
        await bao.Login(Setup.DefaultClient, password);
        var names = new HashSet<string>();
        foreach (var record in await Setup.ListSecrets(bao))
            foreach (var field in (await Setup.Fields(bao, record)).Fields ?? []) names.Add(record + "#" + field);
        return names;
    }

    /// <summary>Keeps the newest backup of each of the last days and weeks. Touches only backups of this store and phrase.</summary>
    static void Prune(string folder, string id, DateTimeOffset now)
    {
        var all = Directory.GetFiles(folder, $"keyknock-{id}-*.kkbackup").Select(f => (File: f, Match: BackupName().Match(f))).Where(f => f.Match.Success)
            .Select(f => (f.File, Day: DateOnly.ParseExact(f.Match.Groups[1].Value, "yyyy-MM-dd"))).OrderByDescending(f => f.File).ToList();
        foreach (var file in all.Select(f => f.File).Except(Keep(all, DateOnly.FromDateTime(now.LocalDateTime))))
            try { File.Delete(file); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { Log.Warn($"Could not delete the old backup {file}: {x.Message}"); }
    }

    /// <param name="all">Newest first.</param>
    public static IEnumerable<string> Keep(IReadOnlyList<(string File, DateOnly Day)> all, DateOnly today) =>
        all.Where(f => f.Day.DayNumber > today.DayNumber - KeepDays).GroupBy(f => f.Day).Select(g => g.First().File)
            .Union(all.Where(f => f.Day.DayNumber > today.DayNumber - 7 * KeepWeeks).GroupBy(f => (f.Day.DayNumber + 6) / 7).Select(g => g.First().File));

    /// <summary>kk backup.</summary>
    async Task<IResult> TakeBackup(HttpRequest request)
    {
        using var caller = new BaoClient(settings.Address) { Token = request.Headers[TokenHeader].ToString() };
        if (caller.Token.Length == 0 || (await caller.Send(HttpMethod.Get, "auth/token/lookup-self")).Status != 200) return Results.Text("log in to OpenBao first", statusCode: 401);
        if (Backup == null) return Results.Text("backups are off: choose \"Backups...\" in the menu of KeyKnock's icon near the clock", statusCode: 409);
        try { await BackupNow(); return Results.Text(Backup.LastFile); }
        catch (Exception x) when (!_stop.IsCancellationRequested) { return Results.Text("the backup failed: " + x.Message, statusCode: 502); }
    }

    [GeneratedRegex(@"-(\d{4}-\d\d-\d\d)-\d{6}\.kkbackup$")] private static partial Regex BackupName();
}

public static partial class Setup
{
    /// <summary>A port that is free together with the next two (OpenBao uses the next one, the hook the one after).</summary>
    public static int FreePort()
    {
        while (true)
        {
            var port = 21000 + Random.Shared.Next(9000) * 3;
            if (Enumerable.Range(port, 3).All(IsFree)) return port;
        }
    }

    static bool IsFree(int port)
    {
        try { using var l = new TcpListener(IPAddress.Loopback, port) { ExclusiveAddressUse = true }; l.Start(); return true; }
        catch (SocketException) { return false; }
    }

    /// <summary>KeyKnock must never talk to an OpenBao it did not start.</summary>
    static void CheckPorts(Settings settings)
    {
        foreach (var port in new[] { settings.Port, settings.Port + 1, settings.HookPort })
            if (!IsFree(port)) throw new InvalidOperationException($"Port {port} is in use: KeyKnock or another OpenBao is running. Nothing was changed.");
    }

    /// <summary>Makes a store from a backup, in a data folder that has none yet.</summary>
    public static async Task Restore(DataFolder data, Settings settings, BackupContent content, CancellationToken ct = default)
    {
        if (data.IsSetUp || Directory.Exists(data.BaoData)) throw new InvalidOperationException($"There is a store in {data.Root} already. Move that folder away first.");
        settings.BaoPath = FindBao(settings.BaoPath);
        CheckPorts(settings);
        data.Create();
        data.SaveSettings(settings);
        data.SaveSecret("seal", content.Keys["seal"]);
        await using (var host = new KeyKnockHost(data, settings))
        {
            await host.Start(ct);
            await LoadSnapshot(host.Bao, content, ct);
        }
        File.WriteAllText(ClientsFile(data), content.Clients);
        foreach (var (name, value) in content.Keys.Where(k => k.Key != "tray")) data.SaveSecret(name, value);
        data.SaveSecret("tray", content.Keys["tray"]); // last: it marks a finished setup
    }

    /// <summary>
    /// Fills an empty OpenBao that runs with the seal key of the backup. Everything its own init makes is replaced.
    /// The hook port must be the one of the backup: the snapshot holds the audit device, and OpenBao does not start with another address.
    /// </summary>
    public static async Task LoadSnapshot(BaoClient bao, BackupContent content, CancellationToken ct)
    {
        await bao.WaitFor([501], TimeSpan.FromSeconds(60), ct);
        var init = await bao.Must(HttpMethod.Put, "sys/init", new { recovery_shares = 1, recovery_threshold = 1 }, ct);
        bao.Token = (string?)init?["root_token"];
        await bao.WaitFor([200], TimeSpan.FromSeconds(60), ct);
        await bao.Upload("sys/storage/raft/snapshot-force", content.Snapshot, ct);
        // "ready" may still mean the store before the snapshot; a login of the backup works only after it
        for (var end = DateTime.UtcNow.AddSeconds(30); ; await Task.Delay(100, ct))
            try
            {
                await bao.Login(AccessEvent.TrayUser, content.Keys["tray"], ct);
                bao.Token = null;
                return;
            }
            catch (Exception x) when (x is BaoException or HttpRequestException)
            {
                if (DateTime.UtcNow > end) throw new InvalidDataException("OpenBao did not take the snapshot: " + x.Message, x);
            }
    }

    /// <summary>Restores a backup file with its phrase, and goes on with nightly backups into the same folder with the same phrase.</summary>
    public static async Task Restore(DataFolder data, string? bao, string file, string phrase, CancellationToken ct = default)
    {
        var bytes = await File.ReadAllBytesAsync(file, ct);
        var l = BackupFile.ReadLock(bytes);
        var key = await Task.Run(() => BackupFile.Unlock(l, phrase), ct);
        var content = BackupFile.Read(bytes, key);
        content.Settings.BaoPath = FindBao(bao);
        await Restore(data, content.Settings, content, ct);
        data.SaveSecret("backup", Convert.ToHexString(key));
        new BackupState(Path.GetDirectoryName(Path.GetFullPath(file))!, l, content.Time, Path.GetFullPath(file), Checked: DateTimeOffset.Now).Save(data);
    }
}
