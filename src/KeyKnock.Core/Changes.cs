using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;

using System.Net;

namespace KeyKnock;

[JsonConverter(typeof(JsonStringEnumConverter<ChangeKind>))]
public enum ChangeKind { Set, AskAdd, AskRemove, ClientSet, ClientRemove }

/// <summary>One change a program asks for. Name: the record, the ask pattern or the client.</summary>
public sealed record Change(ChangeKind Kind, string Name, string Field = "", string Value = "", string[]? Read = null)
{
    public static Change Set(SecretRef secret, string value) => new(ChangeKind.Set, secret.Name, secret.Field, value);

    /// <summary>Without the value, so that no message or log can show it.</summary>
    public override string ToString() => $"{Kind} {Name}";
}

/// <summary>What kk sends to KeyKnock.</summary>
public sealed record ChangeOrder(string Why, string Program, string Folder, Change[] Changes);

/// <summary>A line of the question window: what is going to happen, without values.</summary>
/// <param name="Weakens">It gives somebody more, or makes KeyKnock ask less.</param>
public sealed record ChangeLine(string Action, string What, bool Weakens = false);

/// <summary>What the owner is asked. KeyKnock itself does exactly these lines after the answer "yes".</summary>
public sealed record ChangeQuestion(AccessEvent Event, IReadOnlyList<ChangeLine> Lines);

/// <summary>
/// Changes of records, ask rules and clients. No account of a program may write to the store, so a program
/// asks KeyKnock, KeyKnock shows the owner the list and carries it out itself. The list is therefore not a
/// claim of the program. KeyKnock marks its own requests with a number known only to this process, and the
/// audit hook refuses a write without it, also one made with KeyKnock's own account.
/// </summary>
public sealed partial class KeyKnockHost
{
    public const string TokenHeader = "X-KeyKnock-Token";

    sealed record Step(string Name, List<ChangeLine> Lines, string[] Paths, Func<BaoClient, Task> Do);
    sealed record Running(AccessEvent Order, HashSet<string> Paths);

    // the number of a change being carried out → who asked for it and what it may write
    readonly ConcurrentDictionary<string, Running> _running = new();
    // one change at a time: a program can not cover the screen with windows, and nothing changes behind an open question
    readonly SemaphoreSlim _changing = new(1, 1);
    // held while an allowed change is carried out, not while the owner is asked; closing KeyKnock waits for it
    readonly SemaphoreSlim _writing = new(1, 1);

    /// <summary>Asks the owner about changes. Without it nothing can be changed.</summary>
    public Func<ChangeQuestion, Task<bool?>>? AskChange { get; set; }

    /// <summary>The store was made by an older KeyKnock: changes work after <see cref="SetPhrase"/>.</summary>
    public bool NeedsUpdate { get; private set; }

    async Task CheckVersion()
    {
        NeedsUpdate = !await Tray(Setup.MayChange);
        await CheckMayRemember();
    }

    static IPEndPoint? CallerOf(HttpRequest request) =>
        request.HttpContext.Connection is { RemoteIpAddress: { } address, RemotePort: var port } ? new(address, port) : null;

    async Task<IResult> TakeOrder(HttpRequest request)
    {
        try
        {
            // The caller shows the token of its own login: that is who asks. A web page can not send this header.
            CheckServer(); // another OpenBao could say that anybody is anybody
            using var caller = new BaoClient(settings.Address) { Token = request.Headers[TokenHeader].ToString() };
            var (status, self) = caller.Token.Length == 0 ? (403, null) : await caller.Send(HttpMethod.Get, "auth/token/lookup-self");
            if (status != 200) return Results.Text("log in to OpenBao first", statusCode: 401);
            var who = AccessEvent.Account((string?)self?["data"]?["display_name"]);
            var order = await request.ReadFromJsonAsync<ChangeOrder>();
            if (order?.Changes is not { Length: > 0 }) return Results.Text("no changes", statusCode: 400);
            if (NeedsUpdate) return Results.Text("this store was made by an older KeyKnock: make a recovery phrase in KeyKnock's settings (menu of its icon near the clock)", statusCode: 409);

            await _changing.WaitAsync(request.HttpContext.RequestAborted);
            try { return await CarryOut(who, order, CallerProgram.Find(CallerOf(request), settings.HookPort)); }
            finally { _changing.Release(); }
        }
        catch (HttpRequestException x) { return Results.Text(x.Message, statusCode: 503); }
        catch (Exception x) when (x is JsonException or ArgumentException or FormatException) { return Results.Text(x.Message, statusCode: 400); }
    }

    async Task<IResult> CarryOut(string who, ChangeOrder order, Caller caller)
    {
        var steps = await Plan(order.Changes);
        if (steps.Count == 0) return Results.Text("nothing to change");
        var e = new AccessEvent(DateTimeOffset.Now, AccessKind.AskChange, who, string.Join(", ", steps.Select(s => s.Name)),
            AccessEvent.Clean(order.Program), AccessEvent.Clean(order.Why), AccessEvent.Clean(order.Folder)) { RequestId = Guid.NewGuid().ToString() }.By(caller);

        // what weakens the protection comes first: it must not hide at the end of a long list
        ChangeLine[] lines = [.. steps.SelectMany(s => s.Lines).OrderBy(l => l.Weakens ? 0 : 1)];

        Record(e);
        bool? answer = null;
        try { if (AskChange != null) answer = await AskChange(new(e, lines)).WaitAsync(TimeSpan.FromSeconds(settings.AnswerSeconds + 5)); }
        catch (TimeoutException) { }
        catch (Exception x) { Log.Error("The question window failed", x); Problem?.Invoke("The question window failed: " + x.Message); }
        var kind = Record(e with { Time = DateTimeOffset.Now, Kind = answer switch { true => AccessKind.Allowed, false => AccessKind.Denied, null => AccessKind.NoAnswer } });
        if (kind != AccessKind.Allowed) return Results.Text(kind.ToString(), statusCode: 403);

        var done = new List<string>();
        await _writing.WaitAsync();
        try
        {
            await WriteOwn(e, steps.SelectMany(s => s.Paths), async bao =>
            {
                foreach (var step in steps) { await step.Do(bao); done.Add(step.Name); }
            });
        }
        catch (Exception x) when (x is BaoException or HttpRequestException or TaskCanceledException or IOException or InvalidOperationException)
        {
            Log.Error($"A change failed after: {string.Join(", ", done)}", x);
            return Results.Text($"{x.Message}\nDone before that: {(done.Count == 0 ? "nothing" : string.Join(", ", done))}", statusCode: 500);
        }
        finally { _writing.Release(); }
        return Results.Text(string.Join('\n', done));
    }

    /// <summary>Writes with KeyKnock's own account. The hook lets exactly these paths through, and only while this runs.</summary>
    async Task WriteOwn(AccessEvent order, IEnumerable<string> paths, Func<BaoClient, Task> write)
    {
        var number = DataFolder.NewPassword();
        _running[number] = new(order, [.. paths]);
        try
        {
            using var bao = new BaoClient(settings.Address) { Why = order.Why, Program = order.Program, Folder = order.Folder, Change = number };
            await Login(bao, AccessEvent.TrayUser, data.LoadSecret("tray"));
            await write(bao);
            await bao.Send(HttpMethod.Post, "auth/token/revoke-self");
        }
        finally { _running.TryRemove(number, out _); }
    }

    /// <summary>Checks the changes and says what each will do now. Changes that change nothing are left out.</summary>
    async Task<List<Step>> Plan(Change[] changes)
    {
        var steps = new List<Step>();
        // the fields of one record are one write
        foreach (var record in changes.Where(c => c.Kind == ChangeKind.Set).GroupBy(c => c.Name))
        {
            var fields = new Dictionary<string, string>();
            foreach (var c in record)
            {
                if (SecretRef.Parse($"{c.Name}#{c.Field}") is var s && (s.Name, s.Field) != (c.Name, c.Field)) throw new FormatException($"bad record name '{c.Name}'");
                if (string.IsNullOrEmpty(c.Value)) throw new ArgumentException($"empty value for {c.Name}#{c.Field}");
                if (!fields.TryAdd(c.Field, c.Value)) throw new ArgumentException($"two values for {c.Name}#{c.Field}");
            }
            var (_, existing) = await Tray(bao => Setup.Fields(bao, record.Key));
            steps.Add(new(record.Key,
                [.. fields.Keys.Select(f => new ChangeLine(existing == null ? "new record" : existing.Contains(f) ? "replace" : "new field", $"{record.Key}#{f}"))],
                [$"{SecretRef.Mount}/data/{record.Key}"],
                async bao =>
                {
                    // the owner may have used the OpenBao page while the question was open: what the window called new must not replace anything
                    if ((await Setup.Fields(bao, record.Key)).Fields is { } now && (existing == null || fields.Keys.Any(f => now.Contains(f) && !existing.Contains(f))))
                        throw new InvalidOperationException($"somebody changed {record.Key} meanwhile, so it was not written");
                    await Setup.WriteFields(bao, record.Key, fields, isNew: existing == null);
                }));
        }

        var rules = changes.Where(c => c.Kind is ChangeKind.AskAdd or ChangeKind.AskRemove).ToList();
        if (rules.Count > 0)
        {
            var now = await Tray(bao => Setup.ReadAskRules(bao));
            var lines = new List<ChangeLine>();
            foreach (var c in rules)
            {
                Setup.CheckAskPattern(c.Name);
                if (c.Kind == ChangeKind.AskAdd)
                {
                    if (now.Contains(c.Name)) continue;
                    now.Add(c.Name);
                    lines.Add(new("ask me about", c.Name));
                }
                else if (now.Remove(c.Name)) lines.Add(new("STOP asking me about", c.Name, Weakens: true));
                else throw new ArgumentException($"no rule '{c.Name}'; the rules are: {(now.Count == 0 ? "none" : string.Join(", ", now))}");
            }
            if (lines.Count > 0) steps.Add(new("ask rules", lines, [Setup.RulesPath], async bao =>
            {
                // only what the window showed: the list may have changed meanwhile
                var latest = await Setup.ReadAskRules(bao);
                foreach (var c in rules)
                {
                    latest.Remove(c.Name);
                    if (c.Kind == ChangeKind.AskAdd) latest.Add(c.Name);
                }
                await Setup.WriteAskRules(bao, latest);
            }));
        }

        foreach (var c in changes.Where(c => c.Kind is ChangeKind.ClientSet or ChangeKind.ClientRemove))
        {
            Setup.CheckClientName(c.Name);
            string[] paths = [Setup.ClientPolicy(c.Name), $"auth/userpass/users/{c.Name}"];
            // what the client may read now, from OpenBao's own policy
            var before = await Tray(bao => Setup.ClientReads(bao, c.Name));
            if (c.Kind == ChangeKind.ClientRemove)
            {
                if (before == null) throw new ArgumentException($"no client '{c.Name}'");
                steps.Add(new("client " + c.Name, [new("remove the client", c.Name)], paths, bao => Setup.RemoveClient(bao, data, c.Name)));
                continue;
            }
            var read = Setup.CheckReads(c.Read ?? []);
            var more = before == null ? [] : read.Where(r => !before.Any(b => Setup.Covers(b, r))).ToList();
            // one line for every entry, so that none is cut off
            var lines = before == null ? read.Select(r => new ChangeLine($"new client {c.Name} may read", r))
                : more.Count > 0 ? more.Select(r => new ChangeLine($"client {c.Name} may read MORE", r, Weakens: true))
                : read.Select(r => new ChangeLine($"client {c.Name} may read only", r));
            steps.Add(new("client " + c.Name, [.. lines], paths, bao => Setup.SetClient(bao, data, c.Name, read)));
        }
        return steps;
    }
}
