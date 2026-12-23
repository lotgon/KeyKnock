using System.Collections.Immutable;
using System.Text.Json.Nodes;

namespace KeyKnock;

/// <summary>The owner's answer in the question window.</summary>
/// <remarks>CompanyForAnHour: every record under the same first part of the name, such as acme/*.</remarks>
public enum Answer { NoAnswer, Deny, Once, SecretForAnHour, CompanyForAnHour, Always }

/// <summary>One program may read one record without a question.</summary>
/// <param name="Who">The account in OpenBao.</param>
/// <param name="App">The program, see <see cref="Caller.App"/>.</param>
/// <param name="Record">A record name; for an hour also "acme/*".</param>
/// <param name="Until">null: always, until the owner takes it back. Otherwise kept in memory only.</param>
public sealed record Permission(string Who, string App, string Record, DateTimeOffset Since, DateTimeOffset? Until = null)
{
    public bool Covers(AccessEvent e) => App.Length > 0 && Who == e.Who && App.Equals(e.App, StringComparison.OrdinalIgnoreCase)
        && Setup.Covers(Record, e.Secret) && !(Until <= DateTimeOffset.Now);

    public bool IsSame(Permission p) => (Who, App.ToLowerInvariant(), Record, Until) == (p.Who, p.App.ToLowerInvariant(), p.Record, p.Until);
}

/// <summary>What the owner is asked about reads.</summary>
/// <param name="Records">The records one program wants at the same moment: one answer for all of them.</param>
/// <param name="EveryTime">An ask rule matches: these are asked about on every read, so there is no "always".</param>
/// <param name="MayRemember">The program is known and the store can keep a lasting permission.</param>
/// <param name="Settled">Cancelled when the question needs no answer any more.</param>
public sealed record ReadQuestion(AccessEvent Event, IReadOnlyList<string> Records, bool EveryTime, bool MayRemember, CancellationToken Settled);

/// <summary>
/// The first read of a record by a program asks the owner, and the answer can be remembered. Lasting permissions are a
/// record of KeyKnock in OpenBao, like the ask rules: no program may write it.
/// </summary>
public sealed partial class KeyKnockHost
{
    public static readonly TimeSpan GrantTime = TimeSpan.FromHours(1);
    static readonly TimeSpan Together = TimeSpan.FromMilliseconds(300);

    /// <summary>Reads of one process that came at the same moment.</summary>
    sealed class Batch(bool everyTime)
    {
        public readonly bool EveryTime = everyTime;
        public readonly List<AccessEvent> Reads = [];
        public readonly TaskCompletionSource<(Answer Answer, DateTimeOffset? Until)> Answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly CancellationTokenSource Settled = new();
    }

    // process and kind of question → the reads that are still being collected
    readonly Dictionary<string, Batch> _collecting = [];
    // questions on the screen
    readonly List<Batch> _open = [];

    // changed only while _reloading is held
    volatile ImmutableList<Permission> _permissions = [];
    volatile bool _mayRemember;

    /// <summary>What is allowed now, the lasting ones and those for an hour.</summary>
    public IReadOnlyList<Permission> Permissions => [.. _permissions.Where(p => !(p.Until <= DateTimeOffset.Now)).OrderBy(p => p.App).ThenBy(p => p.Record)];

    bool IsAlways(AccessEvent e) => _permissions.Any(p => p.Until == null && p.Covers(e));
    DateTimeOffset? ForAnHour(AccessEvent e) => _permissions.Where(p => p.Until != null && p.Covers(e)).Max(p => p.Until);

    /// <summary>Records the question and the answer. An exception means no answer could be recorded, so: no.</summary>
    async Task<AccessKind> Decide(AccessEvent request, bool everyTime)
    {
        if (ForAnHour(request) is { } granted) return Record(request with { Kind = AccessKind.AllowedByGrant, Until = granted });

        Record(request);
        var (answer, until) = await AskTogether(request, everyTime);
        var kind = answer switch { Answer.NoAnswer => AccessKind.NoAnswer, Answer.Deny => AccessKind.Denied, _ => AccessKind.Allowed };
        var now = DateTimeOffset.Now;
        if (kind != AccessKind.Allowed) _refusals[$"{request.Who}/{request.Secret}"] = (kind, now);
        return Record(request with { Time = now, Kind = kind, Until = until, Always = answer == Answer.Always });
    }

    Task<(Answer Answer, DateTimeOffset? Until)> AskTogether(AccessEvent request, bool everyTime)
    {
        var process = CallerProgram.Pid(request.RemotePort, settings.Port);
        var key = $"{request.Who}|{everyTime}|{(process > 0 ? process.ToString() : "port " + request.RemotePort)}";
        lock (_collecting)
        {
            if (!_collecting.TryGetValue(key, out var batch))
            {
                _collecting[key] = batch = new(everyTime);
                _ = AskSoon(key, batch);
            }
            batch.Reads.Add(request);
            return batch.Answer.Task;
        }
    }

    async Task AskSoon(string key, Batch batch)
    {
        var answer = Answer.NoAnswer;
        DateTimeOffset? until = null;
        try
        {
            await Task.Delay(Together);
            lock (_collecting) { _collecting.Remove(key); _open.Add(batch); }
            var first = batch.Reads[0];
            var known = first.App.Length > 0;
            // the answer to another question may have come while this one was collected
            if (!IsSettled(batch))
            {
                var question = new ReadQuestion(first, [.. batch.Reads.Select(r => r.Secret).Distinct().Order()], batch.EveryTime, known && _mayRemember, batch.Settled.Token);
                try { if (Ask != null) answer = await Ask(question).WaitAsync(TimeSpan.FromSeconds(settings.AnswerSeconds + 5), batch.Settled.Token); }
                catch (TimeoutException) { }
                catch (OperationCanceledException) when (batch.Settled.IsCancellationRequested) { }
            }
            if (answer == Answer.NoAnswer && IsSettled(batch)) answer = Answer.Once;
            // the window does not offer these, and they would hold for more than was asked
            if (answer == Answer.Always && (batch.EveryTime || !_mayRemember) || !known && answer is Answer.Always or Answer.SecretForAnHour or Answer.CompanyForAnHour) answer = Answer.Once;
            if (answer is Answer.SecretForAnHour or Answer.CompanyForAnHour) until = DateTimeOffset.Now + GrantTime;
            if (answer is Answer.Always || until != null)
                try
                {
                    await Remember(first, [.. batch.Reads.Select(r => answer == Answer.CompanyForAnHour ? Company(r.Secret) : r.Secret).Distinct()], until);
                }
                catch (Exception x)
                {
                    Log.Error("A permission could not be saved", x);
                    Problem?.Invoke("The permission could not be saved, so it holds only once: " + x.Message);
                    (answer, until) = (Answer.Once, null);
                }
        }
        catch (Exception x)
        {
            answer = Answer.NoAnswer;
            Log.Error("The question window failed", x);
            Problem?.Invoke("The question window failed: " + x.Message);
        }
        lock (_collecting) _open.Remove(batch);
        batch.Answer.SetResult((answer, until));
    }

    static string Company(string record) => record[..(record.IndexOf('/') + 1)] + "*";

    bool IsSettled(Batch batch) => batch.Reads.All(r => ForAnHour(r) != null || !batch.EveryTime && IsAlways(r));

    async Task Remember(AccessEvent e, string[] records, DateTimeOffset? until)
    {
        await _reloading.WaitAsync();
        try
        {
            var added = records.Select(r => new Permission(e.Who, e.App, r, DateTimeOffset.Now, until)).ToList();
            var next = _permissions.RemoveAll(p => p.Until <= DateTimeOffset.Now || added.Any(a => a.IsSame(p))).AddRange(added);
            if (until == null) await SavePermissions(e, next);
            _permissions = next;
        }
        finally { _reloading.Release(); }
        // the same program may have asked again meanwhile, in a window of its own
        List<Batch> settled;
        lock (_collecting) settled = [.. _open.Where(IsSettled)];
        foreach (var batch in settled) batch.Settled.Cancel();
    }

    /// <summary>The next read asks again. What the program got before stays known to it.</summary>
    public async Task TakeBack(Permission permission)
    {
        await _reloading.WaitAsync();
        try
        {
            if (!_permissions.Any(permission.IsSame)) return;
            var e = new AccessEvent(DateTimeOffset.Now, AccessKind.TakenBack, permission.Who, permission.Record) { App = permission.App };
            _permissions = _permissions.RemoveAll(permission.IsSame); // holds at once, whatever happens to the file
            Record(e);
            if (permission.Until == null) await SavePermissions(e, _permissions);
        }
        finally { _reloading.Release(); }
    }

    Task SavePermissions(AccessEvent e, IEnumerable<Permission> all) =>
        WriteOwn(e, [Setup.PermissionsPath], bao => Setup.WritePermissions(bao, all.Where(p => p.Until == null)));

    /// <summary>The permissions as OpenBao has them; the owner may have changed them on its page. Held: _reloading.</summary>
    async Task ReloadPermissions(bool first)
    {
        if (!_mayRemember) return;
        var saved = await Tray(bao => Setup.ReadPermissions(bao));
        var before = _permissions.Where(p => p.Until == null).ToList();
        _permissions = [.. saved, .. _permissions.Where(p => p.Until != null)];
        if (first) { Log.Info($"Permissions: {saved.Count}"); return; }
        foreach (var p in before.Where(b => !saved.Any(b.IsSame))) Record(new(DateTimeOffset.Now, AccessKind.TakenBack, p.Who, p.Record) { App = p.App });
        foreach (var p in saved.Where(s => !before.Any(s.IsSame))) Record(new(DateTimeOffset.Now, AccessKind.Admin, "permissions", $"added {p.Record} for {p.App}"));
    }

    /// <summary>A store made before there were lasting permissions: KeyKnock gives its own account the right to keep them.</summary>
    async Task CheckMayRemember()
    {
        try
        {
            _mayRemember = !NeedsUpdate && await Tray(Setup.MayRemember);
            if (_mayRemember || NeedsUpdate || StoreLocks.SavedOwnerPassword(data) is not { } password) return;
            using var owner = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "lasting permissions" };
            await owner.Login(Setup.OwnerUser, password);
            await Setup.TrayPolicy(owner);
            await owner.Send(HttpMethod.Post, "auth/token/revoke-self");
            _mayRemember = await Tray(Setup.MayRemember);
            Log.Info("The store can keep lasting permissions now");
        }
        catch (BaoException x) { Log.Error("The store can not keep lasting permissions: a permission holds an hour at most", x); }
    }
}

public static partial class Setup
{
    public const string PermissionsPath = RulesMount + "/data/permissions";

    public static async Task<List<Permission>> ReadPermissions(BaoClient bao)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, PermissionsPath);
        if (status == 404 && body?["errors"] is not JsonArray { Count: > 0 }) return [];
        if (status >= 300) throw new BaoException(status, $"reading the permissions: {status}");
        var result = new List<Permission>();
        foreach (var p in body?["data"]?["data"]?["permissions"] as JsonArray ?? [])
            // the owner can edit it by hand: an entry that is not complete allows nothing
            if (p is JsonObject && (Text(p, "account"), Text(p, "program"), Text(p, "record")) is ({ Length: > 0 } who, { Length: > 0 } app, { Length: > 0 } record))
                result.Add(new(who, app, record, DateTimeOffset.TryParse(Text(p, "since"), out var since) ? since : DateTimeOffset.MinValue));
        return result;
    }

    static string? Text(JsonNode p, string name) => p[name] is JsonValue v && v.TryGetValue<string>(out var text) ? text : null;

    public static Task WritePermissions(BaoClient bao, IEnumerable<Permission> all) => bao.Post(PermissionsPath, new
    {
        data = new { permissions = all.Select(p => new { account = p.Who, program = p.App, record = p.Record, since = p.Since.ToString("O") }).ToArray() },
    });

    /// <summary>Whether KeyKnock's account may write the permissions. Not in a store made before 2026-12-23.</summary>
    public static async Task<bool> MayRemember(BaoClient tray)
    {
        var r = await tray.Post("sys/capabilities-self", new { paths = new[] { PermissionsPath } });
        return (r?["data"]?[PermissionsPath] as JsonArray ?? []).Any(c => (string?)c == "update");
    }
}
