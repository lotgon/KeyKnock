using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace KeyKnock;

/// <summary>The owner's answer in the question window.</summary>
/// <remarks>CompanyForAnHour: every record under the same first part of the name, such as acme/*.</remarks>
public enum Answer { NoAnswer, Deny, Once, SecretForAnHour, CompanyForAnHour }

/// <summary>
/// Runs OpenBao and answers its audit device. OpenBao reports every request before it runs and every
/// answer before it is sent, and refuses the request when the report is not accepted. So a read that
/// could not be recorded, or that the owner did not allow, gives no secret: to any client, not only to kk.
/// </summary>
public sealed partial class KeyKnockHost(DataFolder data, Settings settings, StoreKey? key = null) : IAsyncDisposable
{
    const string HookHeader = "X-KeyKnock-Hook";
    public static readonly TimeSpan GrantTime = TimeSpan.FromHours(1);

    // A new secret for every run: only the OpenBao we started can report to us.
    readonly string _hookSecret = DataFolder.NewPassword();
    // request id → the decision about it; OpenBao may report one request more than once
    readonly ConcurrentDictionary<string, Lazy<Task<AccessKind>>> _asked = new();
    // "client|acme/jira-admin" or "client|acme/*" → until when the owner allowed it. Kept in memory only.
    readonly ConcurrentDictionary<string, DateTimeOffset> _grants = new();
    // "client/acme/jira-admin" → the last refusal, for the client's error message
    readonly ConcurrentDictionary<string, (AccessKind Kind, DateTimeOffset Time)> _refusals = new();
    // The ask rules as last read from OpenBao; null while they are unknown, and then every read asks.
    readonly CancellationTokenSource _stop = new();
    volatile List<string>? _ask;
    // a reload started because somebody wrote KeyKnock's records; a read that may ask waits for it
    volatile Task? _reload;
    readonly SemaphoreSlim _reloading = new(1, 1);
    WebApplication? _web;
    BaoServer? _server;
    volatile bool _ready;

    public BaoClient Bao { get; } = new(settings.Address);
    public History History { get; } = new(data.HistoryFile);

    /// <summary>A new history line. Called on a background thread.</summary>
    public event Action<AccessEvent>? Event;
    public event Action<string>? Problem;

    /// <summary>Asks the owner. Without it every question stays unanswered.</summary>
    public Func<AccessEvent, Task<Answer>>? Ask { get; set; }

    public async Task Start(CancellationToken ct = default)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://127.0.0.1:{settings.HookPort}");
        _web = builder.Build();
        _web.MapPost("/audit", Audit);
        _web.MapPost("/change", TakeOrder);
        _web.MapPost("/backup", TakeBackup);
        _web.MapGet("/refusal/{**what}", (string what) =>
            Results.Text(_refusals.TryGetValue(what, out var r) && r.Time > DateTimeOffset.Now.AddSeconds(-15) ? r.Kind.ToString() : ""));
        await _web.StartAsync(ct);
        Log.Info($"Hook listens on 127.0.0.1:{settings.HookPort}");

        _server = new BaoServer(data, settings, _key.Seal, _hookSecret);
        _server.Crashed += code => Warn($"OpenBao stopped (exit code {code}), starting it again");
        _server.Start();
        _ = WatchAnswers(_stop.Token);
        await Bao.WaitFor([200, 501], TimeSpan.FromSeconds(60), ct);
        var health = await Bao.Health(ct);
        Log.Info($"OpenBao is ready, health {health}");
        if (health == 200 && data.IsSetUp)
        {
            for (var attempt = 1; ; attempt++)
                try { await TryReloadAsk(); await CheckVersion(); break; }
                catch (HttpRequestException) when (attempt < 3) { await Bao.WaitFor([200], TimeSpan.FromSeconds(60), ct); } // it hung and was started again
            if (NeedsUpdate) Log.Warn("The store was made by an older KeyKnock: changes need the update, reads work");
        }
        _ = WatchRules(_stop.Token);
        _ready = health == 200;
        _ = RunBackups(_stop.Token);
    }

    // The last failure to read the rules, so that the same one is reported once and not every retry.
    string? _rulesProblem;

    async Task<bool> TryReloadAsk()
    {
        try
        {
            var rules = await ReloadAsk();
            if (_rulesProblem != null) Log.Info("The ask rules can be read again");
            _rulesProblem = null;
            return true;
        }
        catch (Exception x) when (x is BaoException or HttpRequestException or TaskCanceledException)
        {
            var text = x is BaoException { Status: 403 }
                ? "OpenBao refused KeyKnock reading the ask rules (403). A store made by a KeyKnock older than 2026-12-21 has no ask rules record: make a new store. Until then every read asks."
                : "Could not read the ask rules, every read asks until they are read: " + x.Message;
            if (text != _rulesProblem) { _rulesProblem = text; Warn(text); }
            return false;
        }
    }

    async Task WatchRules(CancellationToken ct)
    {
        var last = DateTime.UtcNow;
        var pause = TimeSpan.FromSeconds(2);
        try
        {
            while (true)
            {
                await Task.Delay(pause, ct);
                // while the rules are unknown, retry ever more slowly (2 s up to a minute); otherwise check once a minute
                if (_ask != null && DateTime.UtcNow - last < TimeSpan.FromMinutes(1)) continue;
                if (!data.IsSetUp || await Bao.Health(ct) != 200) continue;
                if (await TryReloadAsk()) { last = DateTime.UtcNow; pause = TimeSpan.FromSeconds(2); }
                else pause = TimeSpan.FromSeconds(Math.Min(60, pause.TotalSeconds * 2));
            }
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>OpenBao can hang (see aidoc/openbao-notes.md), and then nobody gets a secret until it is started again.</summary>
    async Task WatchAnswers(CancellationToken ct)
    {
        const int limit = 3; // one late answer is normal, for example after the computer slept
        using var bao = new BaoClient(settings.Address);
        var missed = 0;
        try
        {
            while (true)
            {
                if (missed == 0) await Task.Delay(TimeSpan.FromSeconds(5), ct);
                if (!data.IsSetUp || await bao.Answers(TimeSpan.FromSeconds(10), ct)) { missed = 0; continue; } // the setup and a restore block it for a while
                Log.Info($"OpenBao did not answer for 10 seconds ({++missed} of {limit})");
                if (missed < limit) continue;
                Warn("OpenBao does not answer, starting it again");
                _server!.Restart();
                missed = 0;
            }
        }
        catch (OperationCanceledException) { }
    }

    void Warn(string text)
    {
        Log.Warn(text);
        Problem?.Invoke(text);
    }

    /// <summary>The ask rules KeyKnock goes by; empty while they are unknown (then every read asks).</summary>
    public IReadOnlyList<string> AskRules => _ask ?? [];

    /// <summary>
    /// Reads the ask rules from OpenBao. Every rule added or removed since the last read is recorded and
    /// shown, next to the Write line of whoever changed them.
    /// </summary>
    public async Task<IReadOnlyList<string>> ReloadAsk()
    {
        await _reloading.WaitAsync();
        try
        {
            var now = await Tray(bao => Setup.ReadAskRules(bao));
            var before = _ask;
            _ask = now;
            if (before == null || !before.SequenceEqual(now)) Log.Info($"Ask rules: {(now.Count == 0 ? "none" : string.Join(", ", now))}");
            if (before != null)
            {
                foreach (var p in before.Except(now)) Record(new(DateTimeOffset.Now, AccessKind.Admin, "ask rules", "removed " + p));
                foreach (var p in now.Except(before)) Record(new(DateTimeOffset.Now, AccessKind.Admin, "ask rules", "added " + p));
            }
            return now;
        }
        finally { _reloading.Release(); }
    }

    /// <summary>Permissions "for an hour" that are still valid.</summary>
    public IReadOnlyList<(string Client, string Secret, DateTimeOffset Until)> Grants() =>
        [.. _grants.Where(g => g.Value > DateTimeOffset.Now).Select(g => (g.Key.Split('|')[0], g.Key.Split('|')[1], g.Value))];

    public void ForgetGrants() => _grants.Clear();

    async Task<IResult> Audit(HttpRequest request)
    {
        var given = Encoding.UTF8.GetBytes(request.Headers[HookHeader].ToString());
        var isCopy = _copySecret is { } copy && CryptographicOperations.FixedTimeEquals(given, Encoding.UTF8.GetBytes(copy));
        if (!isCopy && !CryptographicOperations.FixedTimeEquals(given, Encoding.UTF8.GetBytes(_hookSecret))) return Results.StatusCode(403);
        using var reader = new StreamReader(request.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync();
        foreach (var line in body.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            JsonNode? record;
            try { record = JsonNode.Parse(line); } catch (JsonException) { return Results.StatusCode(400); }

            if (isCopy)
            {
                if (AccessEvent.Upcoming(record) is not { } wanted || MayCopy(wanted)) continue;
                Refuse(wanted);
                return Results.StatusCode(403);
            }

            // Before the request runs: may it, or does the owner have to allow it?
            if (AccessEvent.Upcoming(record) is { } upcoming)
            {
                var refuse = upcoming.Verdict switch
                {
                    Verdict.OwnerOnly => !IsOwnChange(upcoming) && !IsRecovery(upcoming),
                    Verdict.Root => data.IsSetUp,
                    _ => false,
                };
                if (!refuse && !(upcoming.Verdict == Verdict.Read && await NeedsOwner(upcoming))) continue;
                if (_asked.Count > 2000) _asked.Clear();
                var kind = await _asked.GetOrAdd(upcoming.RequestId ?? "", _ => new(() => refuse ? Task.FromResult(Refuse(upcoming)) : Decide(upcoming))).Value;
                if (kind is not (AccessKind.Allowed or AccessKind.AllowedByGrant)) return Results.StatusCode(403);
                continue;
            }

            // After it: what happened.
            if (AccessEvent.FromAudit(record) is not { } e) continue;
            if (e.RequestId != null && _asked.TryGetValue(e.RequestId, out var asked) && asked.Value is { IsCompletedSuccessfully: true, Result: not (AccessKind.Allowed or AccessKind.AllowedByGrant) })
                continue; // the refusal is in the history already
            if (IsRecovery(e)) e = e with { Who = RecoveryPhrase };
            // a write by KeyKnock itself is shown as a change by the account that asked for it
            if (e.Change.Length > 0 && _running.TryGetValue(e.Change, out var running)) e = e with { Who = running.Who };
            if (e.Program.Length == 0) e = e with { Program = CallerProgram.Name(e.RemotePort) };
            // An exception here becomes a 500 for OpenBao, and OpenBao then refuses the request.
            History.Add(e);
            Publish(e);
            // The owner changed KeyKnock's records: read the rules again. Not awaited, because OpenBao waits
            // for this answer; a read that may ask waits for the reload instead.
            if (e.Mount == Setup.RulesMount && e.Kind is AccessKind.Write or AccessKind.Delete)
                _reload = Task.Run(async () =>
                {
                    try { await ReloadAsk(); }
                    catch (Exception x) { _ask = null; Log.Error("Could not read the changed ask rules", x); Problem?.Invoke("Could not read the changed ask rules, every read asks until they are read: " + x.Message); }
                });
        }
        return Results.Ok();
    }

    bool IsOwnChange(AccessEvent e) => e.Change.Length > 0 && _running.TryGetValue(e.Change, out var running) && running.Paths.Contains(e.Path);

    AccessKind Refuse(AccessEvent e)
    {
        if (e.Program.Length == 0) e = e with { Program = CallerProgram.Name(e.RemotePort) };
        Log.Warn($"Refused: {e.Who} on {e.Path}, program {e.Program}");
        return Record(e with { Kind = AccessKind.Refused });
    }

    // The gate let the owner through already; everybody else is asked about the records that ask.
    async Task<bool> NeedsOwner(AccessEvent e)
    {
        if (_reload is { } reload) await reload;
        return _ask is not { } rules || rules.Any(p => Settings.Matches(p, e.Secret));
    }

    static string CompanyKey(AccessEvent e) => $"{e.Who}|{e.Secret[..(e.Secret.IndexOf('/') + 1)]}*";

    /// <summary>Records the question and the answer. An exception means no answer could be recorded, so: no.</summary>
    async Task<AccessKind> Decide(AccessEvent request)
    {
        if (request.Program.Length == 0) request = request with { Program = CallerProgram.Name(request.RemotePort) };
        var granted = new[] { $"{request.Who}|{request.Secret}", CompanyKey(request) }.Max(k => _grants.GetValueOrDefault(k));
        if (granted > DateTimeOffset.Now) return Record(request with { Kind = AccessKind.AllowedByGrant, Until = granted });

        Record(request);
        var answer = Answer.NoAnswer;
        try { if (Ask != null) answer = await Ask(request).WaitAsync(TimeSpan.FromSeconds(settings.AnswerSeconds + 5)); }
        catch (TimeoutException) { }
        catch (Exception x) { Log.Error("The question window failed", x); Problem?.Invoke("The question window failed: " + x.Message); }

        var now = DateTimeOffset.Now;
        DateTimeOffset? until = answer is Answer.SecretForAnHour or Answer.CompanyForAnHour ? now + GrantTime : null;
        if (until != null) _grants[answer == Answer.CompanyForAnHour ? CompanyKey(request) : $"{request.Who}|{request.Secret}"] = until.Value;
        var kind = answer switch { Answer.NoAnswer => AccessKind.NoAnswer, Answer.Deny => AccessKind.Denied, _ => AccessKind.Allowed };
        if (kind != AccessKind.Allowed) _refusals[$"{request.Who}/{request.Secret}"] = (kind, now);
        return Record(request with { Time = now, Kind = kind, Until = until });
    }

    AccessKind Record(AccessEvent e)
    {
        History.Add(e);
        Publish(e);
        return e.Kind;
    }

    /// <summary>Calls OpenBao as KeyKnock itself, logging in again when the token is gone.</summary>
    public async Task<T> Tray<T>(Func<BaoClient, Task<T>> call)
    {
        if (Bao.Token == null) await Bao.Login(AccessEvent.TrayUser, data.LoadSecret("tray"));
        try { return await call(Bao); }
        catch (BaoException x) when (x.Status == 403)
        {
            await Bao.Login(AccessEvent.TrayUser, data.LoadSecret("tray"));
            return await call(Bao);
        }
    }

    void Publish(AccessEvent e)
    {
        try { Event?.Invoke(e); } catch (Exception x) { Log.Error("Showing an event failed", x); Problem?.Invoke(x.Message); }
    }

    public async ValueTask DisposeAsync()
    {
        Log.Info("Stopping");
        await _stop.CancelAsync();
        await _locking.WaitAsync(); // a new password or phrase is written completely first
        await _backing.WaitAsync(); // a running backup stops and cleans up first
        if (_server != null) await _server.DisposeAsync();
        if (_web != null) await _web.DisposeAsync();
        Bao.Dispose();
    }
}
