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
public enum Answer { NoAnswer, Deny, Once, SecretForAnHour, GroupForAnHour }

/// <summary>
/// Runs OpenBao and answers its audit device. OpenBao reports every request before it runs and every
/// answer before it is sent, and refuses the request when the report is not accepted. So a read that
/// could not be recorded, or that the owner did not allow, gives no secret: to any client, not only to kk.
/// </summary>
public sealed class KeyKnockHost(DataFolder data, Settings settings) : IAsyncDisposable
{
    const string HookHeader = "X-KeyKnock-Hook";
    public static readonly TimeSpan GrantTime = TimeSpan.FromHours(1);

    // A new secret for every run: only the OpenBao we started can report to us.
    readonly string _hookSecret = DataFolder.NewPassword();
    // request id → the decision about it; OpenBao may report one request more than once
    readonly ConcurrentDictionary<string, Lazy<Task<AccessKind>>> _asked = new();
    // "client|group/name" or "client|group/*" → until when the owner allowed it. Kept in memory only.
    readonly ConcurrentDictionary<string, DateTimeOffset> _grants = new();
    // "client/group/name" → the last refusal, for the client's error message
    readonly ConcurrentDictionary<string, (AccessKind Kind, DateTimeOffset Time)> _refusals = new();
    WebApplication? _web;
    BaoServer? _server;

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
        _web.MapGet("/refusal/{**what}", (string what) =>
            Results.Text(_refusals.TryGetValue(what, out var r) && r.Time > DateTimeOffset.Now.AddSeconds(-15) ? r.Kind.ToString() : ""));
        await _web.StartAsync(ct);

        _server = new BaoServer(data, settings, _hookSecret);
        _server.Crashed += code => Problem?.Invoke($"OpenBao stopped (exit code {code}), starting it again");
        _server.Start();
        await Bao.WaitFor([200, 501], TimeSpan.FromSeconds(60), ct);
    }

    /// <summary>Permissions "for an hour" that are still valid.</summary>
    public IReadOnlyList<(string Client, string Secret, DateTimeOffset Until)> Grants() =>
        [.. _grants.Where(g => g.Value > DateTimeOffset.Now).Select(g => (g.Key.Split('|')[0], g.Key.Split('|')[1], g.Value))];

    public void ForgetGrants() => _grants.Clear();

    async Task<IResult> Audit(HttpRequest request)
    {
        var given = Encoding.UTF8.GetBytes(request.Headers[HookHeader].ToString());
        if (!CryptographicOperations.FixedTimeEquals(given, Encoding.UTF8.GetBytes(_hookSecret))) return Results.StatusCode(403);
        using var reader = new StreamReader(request.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync();
        foreach (var line in body.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            JsonNode? record;
            try { record = JsonNode.Parse(line); } catch (JsonException) { return Results.StatusCode(400); }

            // Before the read: does the owner have to allow it?
            if (AccessEvent.Upcoming(record) is { RequestId: not null } upcoming && NeedsOwner(upcoming))
            {
                if (_asked.Count > 2000) _asked.Clear();
                var kind = await _asked.GetOrAdd(upcoming.RequestId, _ => new(() => Decide(upcoming))).Value;
                if (kind is not (AccessKind.Allowed or AccessKind.AllowedByGrant)) return Results.StatusCode(403);
                continue;
            }

            // After it: what happened.
            if (AccessEvent.FromAudit(record) is not { } e) continue;
            if (e.RequestId != null && _asked.TryGetValue(e.RequestId, out var asked) && asked.Value is { IsCompletedSuccessfully: true, Result: not (AccessKind.Allowed or AccessKind.AllowedByGrant) })
                continue; // the refusal is in the history already
            if (e.Program.Length == 0) e = e with { Program = CallerProgram.Name(e.RemotePort) };
            // An exception here becomes a 500 for OpenBao, and OpenBao then refuses the request.
            History.Add(e);
            Publish(e);
        }
        return Results.Ok();
    }

    // The owner typed the owner password to log in; everybody else is asked about the groups that ask.
    bool NeedsOwner(AccessEvent e) => e.Who != Setup.OwnerUser
        && settings.Groups.FirstOrDefault(g => e.Secret.StartsWith(g.Name + "/")) is { Ask: true };

    static string GroupKey(AccessEvent e) => $"{e.Who}|{e.Secret[..(e.Secret.IndexOf('/') + 1)]}*";

    /// <summary>Records the question and the answer. An exception means no answer could be recorded, so: no.</summary>
    async Task<AccessKind> Decide(AccessEvent request)
    {
        if (request.Program.Length == 0) request = request with { Program = CallerProgram.Name(request.RemotePort) };
        var granted = new[] { $"{request.Who}|{request.Secret}", GroupKey(request) }.Max(k => _grants.GetValueOrDefault(k));
        if (granted > DateTimeOffset.Now) return Record(request with { Kind = AccessKind.AllowedByGrant, Until = granted });

        Record(request);
        var answer = Answer.NoAnswer;
        try { if (Ask != null) answer = await Ask(request).WaitAsync(TimeSpan.FromSeconds(settings.AnswerSeconds + 5)); }
        catch (TimeoutException) { }
        catch (Exception x) { Problem?.Invoke("The question window failed: " + x.Message); }

        var now = DateTimeOffset.Now;
        DateTimeOffset? until = answer is Answer.SecretForAnHour or Answer.GroupForAnHour ? now + GrantTime : null;
        if (until != null) _grants[answer == Answer.GroupForAnHour ? GroupKey(request) : $"{request.Who}|{request.Secret}"] = until.Value;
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
    public async Task<JsonNode?> Tray(Func<BaoClient, Task<JsonNode?>> call)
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
        try { Event?.Invoke(e); } catch (Exception x) { Problem?.Invoke(x.Message); }
    }

    public async ValueTask DisposeAsync()
    {
        if (_server != null) await _server.DisposeAsync();
        if (_web != null) await _web.DisposeAsync();
        Bao.Dispose();
    }
}
