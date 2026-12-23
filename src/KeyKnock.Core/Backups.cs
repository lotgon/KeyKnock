using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;

namespace KeyKnock;

/// <summary>Whether and how backups run: backup.json in the data folder.</summary>
public sealed record BackupState(string Folder, DateTimeOffset? Last = null, string? LastFile = null, DateTimeOffset? Tried = null, string? Error = null,
    DateTimeOffset? Checked = null, ReadableCopy? Readable = null)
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
    /// Makes the first backup, restores it for a check, and only then switches the nightly backups to this folder.
    /// </summary>
    public async Task SwitchOnBackups(string folder)
    {
        folder = Path.GetFullPath(folder);
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException($"There is no folder {folder}");
        if ((folder + "\\").StartsWith(data.Root + "\\", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Choose a folder outside KeyKnock's own data folder.");
        await _backing.WaitAsync(_stop.Token);
        try
        {
            await First(folder, Backup?.Readable);
            Record(new(DateTimeOffset.Now, AccessKind.Admin, AccessEvent.TrayUser, "backups are on: " + folder, "KeyKnock"));
        }
        finally { _backing.Release(); }
    }

    /// <summary>Everything a backup does, before anything is switched on. When it fails, all stays as it was.</summary>
    async Task First(string folder, ReadableCopy? copy)
    {
        var now = DateTimeOffset.Now;
        var names = await Names();
        var (file, bytes, _) = await WriteBackup(folder);
        var text = await CheckRestore(bytes, names, read: copy != null);
        if (copy != null) await WriteReadable(folder, copy, text!);
        Set(new(folder, now, file, now, null, now, copy));
    }

    /// <summary>
    /// From now on every backup comes with a readable copy, see <see cref="ReadableCopy"/>. The first one is made at once.
    /// It holds everything for whoever knows the archive password, so it takes the owner password.
    /// </summary>
    /// <exception cref="WrongPasswordException">Nothing was changed.</exception>
    /// <exception cref="ArgumentException">The archive password can not be used. Nothing was changed.</exception>
    public async Task SwitchOnReadable(string ownerPassword, string archivePassword)
    {
        ReadableCopy.CheckPassword(archivePassword);
        if (archivePassword == ownerPassword) throw new ArgumentException("Choose another password than the owner password.");
        if (SevenZip.Find() == null) throw new ArgumentException(No7Zip);
        if (!await IsOwner(ownerPassword, "readable copy")) throw new WrongPasswordException();
        // KeyKnock would keep it, and guessing it in the archive is cheaper than in the backup
        if (StoreLocks.Load(data).OpensWithPhrase(archivePassword)) throw new ArgumentException("Choose another password than the recovery phrase.");
        await _backing.WaitAsync(_stop.Token);
        try
        {
            var state = Backup ?? throw new InvalidOperationException("Switch on the backups first.");
            await First(state.Folder, ReadableCopy.New(archivePassword, BackupKey));
            Record(new(DateTimeOffset.Now, AccessKind.Admin, AccessEvent.TrayUser, "readable copies are on: " + state.Folder, "KeyKnock"));
        }
        finally { _backing.Release(); }
    }

    /// <summary>No more readable copies. The files made until now stay.</summary>
    public async Task SwitchOffReadable()
    {
        await _backing.WaitAsync(_stop.Token);
        try
        {
            if (Backup is not { Readable: not null } state) return;
            Set(state with { Readable = null });
            Record(new(DateTimeOffset.Now, AccessKind.Admin, AccessEvent.TrayUser, "readable copies are off", "KeyKnock"));
        }
        finally { _backing.Release(); }
    }

    const string No7Zip = "7-Zip is not installed. Install it from 7-zip.org, KeyKnock uses it to make the archive.";

    /// <summary>Makes a backup now. A failure is recorded, shown and thrown.</summary>
    public async Task BackupNow(bool check = false)
    {
        await _backing.WaitAsync(_stop.Token);
        try
        {
            var state = Backup ?? throw new InvalidOperationException("Backups are off: switch them on in KeyKnock's settings (menu of its icon).");
            var (before, now) = (state, DateTimeOffset.Now);
            try
            {
                var names = await Names();
                var (file, bytes, id) = await WriteBackup(state.Folder);
                state = state with { Last = now, LastFile = file, Tried = now, Error = null };
                string? text = null;
                // the readable copy is made from the restored backup, so with it every backup is checked
                if (check || state.Readable != null || state.Checked is not { } last || now - last > CheckEvery)
                {
                    state = state with { Checked = null }; // when the check fails, the next backup is checked again
                    text = await CheckRestore(bytes, names, read: state.Readable != null);
                    state = state with { Checked = now };
                }
                before = state; // this backup is good, whatever happens to the readable copy
                Prune(state.Folder, $"keyknock-{id}-*.kkbackup", now);
                if (state.Readable is { } copy)
                {
                    await WriteReadable(state.Folder, copy, text!);
                    Prune(state.Folder, $"keyknock-{copy.Id}-readable-*.7z", now);
                }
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

    byte[] BackupKey => _key.Key ?? throw new InvalidOperationException("A backup needs a recovery phrase: make one in KeyKnock's settings (menu of its icon).");

    async Task<(string File, byte[] Bytes, string Id)> WriteBackup(string folder)
    {
        var key = BackupKey;
        var l = StoreLocks.Load(data).Phrase;
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException($"There is no folder {folder}");
        var snapshot = await Tray(bao => bao.Download("sys/storage/raft/snapshot", _stop.Token));
        var keys = data.Secrets().Where(n => n == "tray" || n.StartsWith("client-")).ToDictionary(n => n, data.LoadSecret);
        keys["seal"] = _key.Seal;
        var bytes = BackupFile.Write(l, key, new(DateTimeOffset.Now, snapshot, keys, settings, JsonSerializer.Serialize(Setup.Clients(data))));

        var file = Path.Combine(folder, $"keyknock-{l.Id}-{DateTime.Now:yyyy-MM-dd-HHmmss}.kkbackup");
        await Place(bytes, file);
        Log.Info($"Backup written: {file}, {bytes.Length} bytes");
        return (file, bytes, l.Id);
    }

    /// <summary>Makes the archive, reads it back with 7-Zip and compares, and only then puts it into the folder.</summary>
    async Task WriteReadable(string folder, ReadableCopy copy, string text)
    {
        var password = copy.OpenPassword(BackupKey);
        var exe = SevenZip.Find() ?? throw new FileNotFoundException(No7Zip);
        var local = Path.Combine(data.Root, "readable.7z");
        File.Delete(local);
        try
        {
            var plain = Encoding.UTF8.GetBytes(text);
            await SevenZip.Create(exe, local, "secrets.txt", password, plain, _stop.Token);
            if (!(await SevenZip.Read(exe, local, password, _stop.Token)).AsSpan().SequenceEqual(plain)) throw new InvalidDataException("7-Zip reads something else from the readable copy than was written.");
            var file = Path.Combine(folder, $"keyknock-{copy.Id}-readable-{DateTime.Now:yyyy-MM-dd-HHmmss}.7z");
            var bytes = await File.ReadAllBytesAsync(local, _stop.Token);
            await Place(bytes, file);
            Log.Info($"Readable copy written: {file}, {bytes.Length} bytes");
        }
        catch (Exception x) when (!_stop.IsCancellationRequested) { throw new IOException("The readable copy: " + x.Message, x); }
        finally { try { File.Delete(local); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { } }
    }

    /// <summary>The file is there completely or not at all, and is read again before it counts.</summary>
    async Task Place(byte[] bytes, string file)
    {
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
    }

    // The restored copy reports to this KeyKnock, because the address of the hook is part of the store and OpenBao
    // refuses another one. Its reports carry this secret; null while no check runs.
    volatile string? _copySecret;

    // marks the reads for the readable copy; null while none is made
    volatile string? _copyRead;

    /// <summary>
    /// The copy holds every secret, so its hook lets names through and nothing else. The root token, and values for the
    /// readable copy, are for this process only.
    /// </summary>
    bool MayCopy(AccessEvent e) => e.Verdict == Verdict.Pass
        || (e.Verdict == Verdict.Root || e.Verdict == Verdict.Read && _copyRead is { } mark && e.Change == mark) && CallerProgram.Pid(e.RemotePort) == Environment.ProcessId;

    /// <summary>Restores the backup into a temporary store and looks for the names of all records and fields in it.</summary>
    /// <param name="names">What the live store held before the snapshot.</param>
    /// <param name="read">Also read the values, and return the text of the readable copy. Otherwise no value is read.</param>
    async Task<string?> CheckRestore(byte[] bytes, HashSet<string> names, bool read)
    {
        var folder = new DataFolder(Path.Combine(data.Root, "restore-check"));
        if (Directory.Exists(folder.Root)) Directory.Delete(folder.Root, true);
        try
        {
            var content = BackupFile.Read(bytes, BackupKey);
            var other = new Settings { Port = Setup.FreePort(), HookPort = settings.HookPort, BaoPath = settings.BaoPath };
            folder.Create();
            _copySecret = DataFolder.NewPassword();
            await using var server = new BaoServer(folder, other, content.Keys["seal"], _copySecret);
            server.Start();
            using var bao = new BaoClient(other.Address);
            await Setup.LoadSnapshot(bao, content, _stop.Token);
            var restored = await Names(bao, content.Keys["client-" + Setup.DefaultClient]);
            if (names.Except(restored).ToList() is { Count: > 0 } missing) throw new InvalidDataException($"The restored backup lacks {missing.Count} of {names.Count} fields.");
            Log.Info($"The backup was restored for a check: {restored.Count} fields");
            if (!read) return null;

            bao.Change = _copyRead = DataFolder.NewPassword();
            var records = new List<(string, IReadOnlyDictionary<string, string>)>();
            foreach (var record in restored.Select(n => n[..n.IndexOf('#')]).Distinct())
                records.Add((record, await Setup.ReadSecret(bao, SecretRef.Parse(record)) ?? throw new InvalidDataException($"The restored backup has no values for {record}.")));
            if (restored.Except(records.SelectMany(r => r.Item2.Keys.Select(f => r.Item1 + "#" + f))).Any()) throw new InvalidDataException("The restored backup lacks values.");
            return ReadableCopy.Text(records, content.Time);
        }
        finally
        {
            _copySecret = _copyRead = null;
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

    /// <summary>Keeps the newest file of each of the last days and weeks.</summary>
    /// <param name="files">The id in it is the one of this phrase or archive password, so files of another store or password stay.</param>
    static void Prune(string folder, string files, DateTimeOffset now)
    {
        var all = Directory.GetFiles(folder, files).Select(f => (File: f, Match: BackupName().Match(f))).Where(f => f.Match.Success)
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
        if (Backup == null) return Results.Text("backups are off: switch them on in KeyKnock's settings (menu of its icon near the clock)", statusCode: 409);
        try { await BackupNow(); return Results.Text(Backup.LastFile); }
        catch (Exception x) when (!_stop.IsCancellationRequested) { return Results.Text("the backup failed: " + x.Message, statusCode: 502); }
    }

    [GeneratedRegex(@"-(\d{4}-\d\d-\d\d)-\d{6}\.(?:kkbackup|7z)$")] private static partial Regex BackupName();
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
    internal static void CheckPorts(Settings settings)
    {
        foreach (var port in new[] { settings.Port, settings.Port + 1, settings.HookPort })
            if (!IsFree(port)) throw new InvalidOperationException($"Port {port} is in use: KeyKnock or another OpenBao is running. Nothing was changed.");
    }

    /// <summary>
    /// Makes a store from a backup file and its recovery phrase, in a data folder that has none yet. The owner password is
    /// a new one, so the phrase is all the owner has to have. Nightly backups go on into the folder of the file.
    /// </summary>
    public static async Task<StoreKey> Restore(DataFolder data, string? bao, string file, string phrase, string newPassword, CancellationToken ct = default)
    {
        CheckOwnerPassword(newPassword);
        var bytes = await File.ReadAllBytesAsync(file, ct);
        var l = BackupFile.ReadLock(bytes);
        var opened = await Task.Run(() => Phrase.Open(l, phrase).Key, ct);
        var content = BackupFile.Read(bytes, opened);
        var settings = content.Settings;
        var key = new StoreKey(opened, content.Keys["seal"]);
        if (data.IsSetUp || Directory.Exists(data.BaoData)) throw new InvalidOperationException($"There is a store in {data.Root} already. Move that folder away first.");
        settings.BaoPath = FindBao(bao);
        CheckPorts(settings);
        data.Create();
        data.SaveSettings(settings);
        (await Task.Run(() => StoreLocks.New(l, newPassword, opened, key.Seal), ct)).Save(data);
        await using (var host = new KeyKnockHost(data, settings, key))
        {
            await host.Start(ct);
            await LoadSnapshot(host.Bao, content, ct);
            await host.SetOwnerPassword(phrase, newPassword);
        }
        File.WriteAllText(ClientsFile(data), content.Clients);
        foreach (var (name, value) in content.Keys.Where(k => k.Key is not ("tray" or "seal"))) data.SaveSecret(name, value);
        new BackupState(Path.GetDirectoryName(Path.GetFullPath(file))!, content.Time, Path.GetFullPath(file), Checked: DateTimeOffset.Now).Save(data);
        data.SaveSecret("tray", content.Keys["tray"]); // last: it marks a finished setup
        return key;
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
}
