using System.Diagnostics;
using System.Text.Json.Nodes;
using KeyKnock;

return await Cli.Run(args);

sealed class UsageException(string message) : Exception(message);
sealed class RefusedException(string message) : Exception(message);
sealed class MissingException(string message) : Exception(message);

static partial class Cli
{
    const string ClientVariable = "KEYKNOCK_CLIENT";

    const string Help = """
        kk: the command line of KeyKnock

        In a project folder (keyknock.env lists the variables the project may use):
          kk run [--why "<text>"] [--only NAME,NAME] [--as <client>] [--file keyknock.env] [--no-mask] -- <program> [args]
                 Starts the program with the variables of keyknock.env. Secret values in its output become ***.
          kk vars [--as <client>] [--file keyknock.env]
                 Every variable: the record it comes from, set up here or missing, asks every time or not, its comment. No values.

        Records (every change waits for the owner's click in a KeyKnock window; --why "<text>" is shown there):
          kk set <company/service[#field]> [--from-env NAME]
                 Stores a value: typed hidden, read from a pipe, or taken from the environment variable NAME
                 (to move a secret from another tool that puts it there). Field "value" when no #field.
          kk set --from-env NAME,NAME [--file keyknock.env]
                 Stores these environment variables under the records keyknock.env names for them, with one question.
          kk list                               All records and their field names, no values.
          kk import <.env file> --to <company> [--out keyknock.env]
                 Moves the secrets of a .env file into records <company>/<variable> and writes keyknock.env with the
                 same lines and comments. A value that is already stored is reused, whatever record holds it.
          kk ask [add|remove <pattern>]         Records the owner must allow on every read: acme/jira-admin, */prod-*
                                                The rules are kept in OpenBao: the owner allows every change of them.

        Accounts: kk uses the account "default", which may read every record. A restricted client:
          kk client set <name> --read <company/service,company/*>    Creates it or replaces what it may read.
          kk client list | kk client remove <name>
          Use it with --as <name>, or set KEYKNOCK_CLIENT=<name> in the environment of an AI agent.

          kk backup                             A backup now. They run every night once they are switched on in KeyKnock's settings.
          kk restore <file.kkbackup> [--bao <path to bao.exe>]
                 Makes the store of this computer from a backup. Asks for the recovery phrase. Never over an existing store.

          kk setup [--bao <path to bao.exe>] [--port 8200]    First setup. KeyKnock itself must not be running.
          kk status

        There is no command that prints a secret.
        """;

    public static async Task<int> Run(string[] args)
    {
        try
        {
            return args.FirstOrDefault() switch
            {
                "run" => await RunProgram(args[1..]),
                "vars" => await Vars(new Options(args[1..], "--as", "--file")),
                "import" => await Import(new Options(args[1..], "--to", "--out", "--why", "--as")),
                "set" => await Set(new Options(args[1..], "--from-env", "--file", "--why", "--as")),
                "list" => await List(new Options(args[1..], "--as")),
                "ask" => await AskRule(new Options(args[1..], "--why", "--as")),
                "client" => await Client(new Options(args[1..], "--read", "--why", "--as")),
                "setup" => await FirstSetup(new Options(args[1..], "--bao", "--port")),
                "backup" => await Backup(new Options(args[1..], "--as")),
                "restore" => await Restore(new Options(args[1..], "--bao")),
                "status" => await Status(),
                _ => Fail(Help, 2),
            };
        }
        catch (UsageException e) { return Fail(e.Message, 2); }
        catch (Exception e) when (e is ArgumentException or FormatException or InvalidOperationException or IOException) { return Fail(e.Message, 2); }
        catch (Exception e) when (e is WrongPhraseException or InvalidDataException or UnauthorizedAccessException) { return Fail(e.Message, 2); }
        catch (MissingException e) { return Fail(e.Message, 4); }
        catch (RefusedException e) { return Fail(e.Message, 5); }
        catch (BaoException e) when (e.Status == 500) { return Fail("OpenBao refused the request: it could not report it to KeyKnock. Is KeyKnock running?", 3); }
        catch (BaoException e) { return Fail(e.Message, 3); }
        catch (HttpRequestException) { return Fail("no connection: start KeyKnock first", 3); }
        finally { await Logout(); }
    }

    static int Fail(string text, int code)
    {
        Console.Error.WriteLine(code == 2 && text == Help ? text : "kk: " + text);
        return code;
    }

    static (DataFolder Data, Settings Settings) Open()
    {
        var data = new DataFolder();
        if (!data.IsSetUp) throw new UsageException($"KeyKnock is not set up in {data.Root}: run 'kk setup'");
        return (data, data.LoadSettings());
    }

    static BaoClient NewBao(Settings settings) => new(settings.Address) { Program = "kk", Folder = Environment.CurrentDirectory };

    /// <summary>Asks KeyKnock to make the changes. KeyKnock shows them to the owner and makes them itself after a click.</summary>
    static async Task Change(Options o, string command, params Change[] changes)
    {
        var (data, settings) = Open();
        var (bao, _) = await Account(data, settings, o["--as"]);
        using var _1 = bao;
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromMinutes(5) };
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{settings.HookPort}/change");
        request.Headers.Add(KeyKnockHost.TokenHeader, bao.Token);
        request.Content = System.Net.Http.Json.JsonContent.Create(new ChangeOrder(o["--why"] ?? "", command, Environment.CurrentDirectory, changes));
        var sending = http.SendAsync(request);
        if (await Task.WhenAny(sending, Task.Delay(1000)) != sending) Console.Error.WriteLine("kk: the owner is asked in a KeyKnock window, waiting for the answer...");
        HttpResponseMessage response;
        try { response = await sending; }
        catch (TaskCanceledException) { throw new RefusedException("KeyKnock did not answer in 5 minutes: see its history for what was changed"); }
        using (response)
        {
            var text = await response.Content.ReadAsStringAsync();
            switch ((int)response.StatusCode)
            {
                case < 300: return;
                case 400: throw new UsageException(text + "\nNothing was changed.");
                case 403: throw new RefusedException(text == nameof(AccessKind.Denied) ? "the owner denied it, nothing was changed" : "no answer from the owner, nothing was changed");
                case var status: throw new BaoException(status == 500 ? 502 : status, text.Length > 0 ? text : $"KeyKnock answered {status}");
            }
        }
    }

    /// <summary>Logs in as --as, KEYKNOCK_CLIENT or the default account.</summary>
    static async Task<(BaoClient Bao, string Name)> Account(DataFolder data, Settings settings, string? given)
    {
        var name = given ?? (Environment.GetEnvironmentVariable(ClientVariable) is { Length: > 0 } v ? v : Setup.DefaultClient);
        if (!data.HasSecret("client-" + name)) throw new UsageException($"no client '{name}' on this computer: create it with 'kk client set {name} --read ...'");
        var bao = NewBao(settings);
        await bao.Login(name, data.LoadSecret("client-" + name));
        Logins.Add((settings, bao.Token!));
        return (bao, name);
    }

    static readonly List<(Settings Settings, string Token)> Logins = [];

    /// <summary>A login that is left behind stays in OpenBao, and in every backup, for weeks.</summary>
    static async Task Logout()
    {
        foreach (var (settings, token) in Logins)
            try
            {
                using var bao = NewBao(settings);
                bao.Token = token;
                using var end = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await bao.Send(HttpMethod.Post, "auth/token/revoke-self", ct: end.Token);
            }
            catch (Exception e) when (e is HttpRequestException or OperationCanceledException or BaoException) { }
        Logins.Clear();
    }

    static (string File, List<EnvLine> Lines) ProjectFile(string? given)
    {
        var file = given ?? EnvFile.DefaultName;
        if (!File.Exists(file)) throw new UsageException($"no {file} in this folder: create it with 'kk import', or name it with --file");
        return (file, EnvFile.Read(file));
    }

    // ---- run -----------------------------------------------------------------------------------

    static async Task<int> RunProgram(string[] args)
    {
        var split = Array.IndexOf(args, "--");
        if (split < 0 || split == args.Length - 1) throw new UsageException("usage: kk run [options] -- <program> [args]");
        var options = new Options(args[..split], "--as", "--why", "--only", "--file");
        var command = args[(split + 1)..];
        var (data, settings) = Open();
        var (file, lines) = ProjectFile(options["--file"]);
        var only = options["--only"]?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var name in only ?? [])
            if (!lines.Any(e => e.Key == name)) throw new UsageException($"no {name} in {file}");
        var wanted = lines.Where(l => l.Secret == null || only == null || only.Contains(l.Key)).ToList();

        var (bao, client) = await Account(data, settings, options["--as"]);
        using var _ = bao;
        // Everything is checked before anything is read: a missing record starts nothing and asks nobody.
        var ask = await Setup.ReadAskRules(bao);
        var checks = await Project.Check(bao, ask, wanted);
        if (checks.Where(c => c.State == VarState.NotAllowed).Select(c => c.Line.Secret!.Name).Distinct().ToList() is { Count: > 0 } refused)
            throw new RefusedException($"client '{client}' may not read: {string.Join(", ", refused)}. Nothing was started.");
        if (checks.Where(c => c.State is VarState.MissingRecord or VarState.MissingField).ToList() is { Count: > 0 } missing)
            throw new MissingException(MissingText(missing));

        bao.Why = options["--why"];
        bao.Program = Path.GetFileName(command[0]);
        var environment = new Dictionary<string, string>();
        var secrets = new List<string>();
        // One read per record, however many variables come from it, and all at once: KeyKnock then asks one question for them.
        var records = wanted.Where(l => l.Secret != null).DistinctBy(l => l.Secret!.Name).ToDictionary(l => l.Secret!.Name, l => Fetch(bao, settings, client, l.Secret!));
        await Waiting(Task.WhenAll(records.Values));
        foreach (var line in wanted)
        {
            if (line.Secret is not { } secret) { environment[line.Key] = line.Value; continue; }
            environment[line.Key] = (await records[secret.Name]).GetValueOrDefault(secret.Field) ?? throw new MissingException(MissingText([new(line, VarState.MissingField, false)]));
            secrets.Add(environment[line.Key]);
        }
        await Logout(); // the program may run for days
        return await Child.Run(command, environment, options.Has("--no-mask") ? null : new OutputMask(secrets));
    }

    static string MissingText(List<VarCheck> missing)
    {
        var width = missing.Max(c => c.Line.Key.Length);
        var text = new System.Text.StringBuilder("these variables have no value on this computer, nothing was started:\n");
        foreach (var c in missing)
            text.Append($"  {c.Line.Key.PadRight(width)}  {(c.State == VarState.MissingRecord ? "no record" : "no field ")}  add it with:  {Project.SetCommand(c.Line.Secret!)}\n");
        return text.Append("Ask the project's team which account to use, if you do not know.").ToString();
    }

    /// <summary>OpenBao holds the answer while KeyKnock asks the owner: say so, or it looks like a hang.</summary>
    static async Task Waiting(Task reads)
    {
        if (await Task.WhenAny(reads, Task.Delay(1500)) != reads) Console.Error.WriteLine("kk: waiting for the owner's answer in a KeyKnock window...");
        await reads;
    }

    static async Task<Dictionary<string, string>> Fetch(BaoClient bao, Settings settings, string client, SecretRef secret)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, secret.DataPath);
        if (status == 403) throw new RefusedException($"client '{client}' may not read {secret.Name}");
        if (status == 404) throw new MissingException($"no record {secret.Name}: add it with  {Project.SetCommand(secret)}");
        if (status == 500)
        {
            // OpenBao only says "internal error"; KeyKnock knows why it did not let the read through.
            var why = "";
            using var hook = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(5) };
            try { why = await hook.GetStringAsync($"http://127.0.0.1:{settings.HookPort}/refusal/{client}/{secret.Name}"); }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { }
            throw new RefusedException(why switch
            {
                "Denied" => $"the owner denied {secret.Name}",
                "NoAnswer" => $"no answer about {secret.Name}",
                _ => $"{secret.Name} was not given: OpenBao could not report the read to KeyKnock",
            });
        }
        if (status >= 300) throw new BaoException(status, $"reading {secret.Name}: {status}");
        return (body?["data"]?["data"] as JsonObject)?.ToDictionary(p => p.Key, p => p.Value?.ToString() ?? "") ?? [];
    }

    // ---- vars ----------------------------------------------------------------------------------

    static async Task<int> Vars(Options o)
    {
        var (data, settings) = Open();
        var (file, lines) = ProjectFile(o["--file"]);
        var (bao, client) = await Account(data, settings, o["--as"]);
        using var _ = bao;
        var checks = await Project.Check(bao, await Setup.ReadAskRules(bao), lines);
        Console.WriteLine($"{Path.GetFullPath(file)}, account '{client}':\n");
        var rows = checks.Select(c => new[]
        {
            c.Line.Key,
            c.Line.Secret is { } s ? s.ToString()[SecretRef.Scheme.Length..] : "plain value in the file",
            c.State switch
            {
                VarState.Plain => "",
                VarState.Present => c.Asks ? "set up, asks every time" : "set up",
                VarState.MissingRecord => "MISSING record",
                VarState.MissingField => "MISSING field",
                _ => "NOT ALLOWED for this account",
            },
            c.Line.Comment,
        }).ToList();
        var widths = Enumerable.Range(0, 3).Select(i => rows.Count == 0 ? 0 : rows.Max(r => r[i].Length)).ToArray();
        foreach (var r in rows) Console.WriteLine($"  {r[0].PadRight(widths[0])}  {r[1].PadRight(widths[1])}  {r[2].PadRight(widths[2])}  {r[3]}".TrimEnd());
        var missing = checks.Where(c => c.State is VarState.MissingRecord or VarState.MissingField).ToList();
        if (missing.Count > 0)
        {
            Console.WriteLine("\nAdd what is missing:");
            foreach (var command in missing.Select(c => Project.SetCommand(c.Line.Secret!)).Distinct()) Console.WriteLine("  " + command);
        }
        Console.WriteLine("\nStart programs with: kk run -- <program>");
        return missing.Count > 0 ? 4 : 0;
    }

    // ---- import --------------------------------------------------------------------------------

    static async Task<int> Import(Options o)
    {
        if (o.Positional.Count != 1 || o["--to"] is not { Length: > 0 } to) throw new UsageException("usage: kk import <.env file> --to <company> [--out keyknock.env]");
        to = to.Trim('/');
        var (data, settings) = Open();
        var source = Path.GetFullPath(o.Positional[0]);
        var target = Path.GetFullPath(o["--out"] ?? Path.Combine(Path.GetDirectoryName(source)!, EnvFile.DefaultName));
        if (File.Exists(target)) throw new UsageException($"{target} already exists");
        _ = SecretRef.Parse(to + "/x"); // checks the name
        if (EnvFile.UnclearLines(File.ReadAllText(source)) is { Count: > 0 } unclear)
            throw new UsageException($"nothing was changed, {source} has values that can not be moved safely:\n  {string.Join("\n  ", unclear)}\n"
                + "Store such a value yourself through a pipe into 'kk set <company/service>', take it out of the file, and import the rest.");

        var (owner, _) = await Account(data, settings, o["--as"]);
        using var _1 = owner;
        var ask = await Setup.ReadAskRules(owner);
        owner.Why = "kk import: looking for values that are already stored";
        // value → where it already lives, so that one password is kept once however many projects use it
        var stored = new Dictionary<string, SecretRef>();
        var taken = new HashSet<string>();
        var notCompared = new List<string>();
        foreach (var name in await Setup.ListSecrets(owner))
        {
            taken.Add(name);
            if (ask.Any(p => Settings.Matches(p, name))) notCompared.Add(name); // no question for a comparison
        }
        // all at once: one question for them. Without the owner's yes the import goes on, only without sharing.
        var compared = taken.Except(notCompared).Order().Select(name => (Name: name, Read: Compare(owner, name))).ToList();
        await Waiting(Task.WhenAll(compared.Select(c => c.Read)));
        foreach (var (name, read) in compared)
            if (await read is not { } fields) notCompared.Add(name);
            else foreach (var (field, value) in fields) stored.TryAdd(value, new SecretRef(name, field));

        var create = new List<(SecretRef Where, string Value)>();
        var report = new List<string>();
        var conflicts = new List<string>();
        var text = EnvFile.Rewrite(File.ReadAllText(source), e =>
        {
            if (e.Value.StartsWith("encrypted:")) { report.Add($"  {e.Key}: skipped, the value is encrypted by another tool"); return null; }
            if (e.Value.Length == 0 || !EnvFile.LooksSecret(e.Key)) { report.Add($"  {e.Key}: not a secret, kept as it is"); return null; }
            if (stored.TryGetValue(e.Value, out var same)) { report.Add($"  {e.Key}: already stored as {same.Name}#{same.Field}, shared"); return same.ToString(); }
            var where = SecretRef.Parse($"{to}/{e.Key.ToLowerInvariant().Replace('_', '-')}");
            if (taken.Contains(where.Name)) { conflicts.Add($"  {e.Key}: {where.Name} already holds another value"); return null; }
            taken.Add(where.Name);
            stored[e.Value] = where;
            create.Add((where, e.Value));
            report.Add($"  {e.Key}: stored as {where.Name}");
            return where.ToString();
        });
        if (conflicts.Count > 0)
            throw new UsageException("nothing was changed, these names are taken:\n" + string.Join('\n', conflicts) + $"\nRun again with --to {to}/<project or account>.");

        if (create.Count > 0) await Change(o, "kk import", [.. create.Select(c => KeyKnock.Change.Set(c.Where, c.Value))]);
        File.WriteAllText(target, EnvFile.Header + "\n" + text); // the blank line keeps the header apart from the first comment

        Console.WriteLine(string.Join('\n', report));
        if (notCompared.Count > 0) Console.WriteLine($"Not compared with these records, because reading them was not allowed or asks every time: {string.Join(", ", notCompared)}");
        Console.WriteLine($"\nWritten {target} (no values inside: commit it, it is the project's list of variables).");
        Console.WriteLine("Rename records to company/service#field where you like (kk set, then edit the file).");
        Console.WriteLine($"Check the project with 'kk vars' and 'kk run -- <program>', then delete {source} yourself.");
        return 0;
    }

    static async Task<Dictionary<string, string>?> Compare(BaoClient bao, string record)
    {
        try { return await Setup.ReadSecret(bao, SecretRef.Parse(record)) ?? []; }
        catch (BaoException e) when (e.Status is 403 or 500) { return null; }
    }

    // ---- owner commands ------------------------------------------------------------------------

    static async Task<int> Set(Options o)
    {
        if (o.Positional.Count == 0 && o["--from-env"] is { } list) return await SetFromProject(o, list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        if (o.Positional.Count != 1) throw new UsageException("usage: kk set <company/service[#field]> [--from-env NAME] | kk set --from-env NAME,NAME [--file keyknock.env]");
        var secret = SecretRef.Parse(o.Positional[0]);
        var value = o["--from-env"] is { } variable
            ? Environment.GetEnvironmentVariable(variable) ?? throw new UsageException($"no environment variable {variable}")
            : Console.IsInputRedirected ? (await Console.In.ReadToEndAsync()).TrimEnd('\r', '\n') : Ask.Hidden($"Value of {secret.Name}#{secret.Field}: ");
        if (value.Length == 0) throw new UsageException("empty value, nothing stored");
        await Change(o, "kk set", KeyKnock.Change.Set(secret, value));
        Console.WriteLine($"stored {secret.Name}#{secret.Field}");
        return 0;
    }

    /// <summary>Stores environment variables under the records that keyknock.env names for them: one question for all.</summary>
    static async Task<int> SetFromProject(Options o, string[] names)
    {
        var (file, lines) = ProjectFile(o["--file"]);
        var changes = new List<Change>();
        foreach (var name in names.Distinct())
        {
            if (lines.FirstOrDefault(l => l.Key == name)?.Secret is not { } secret) throw new UsageException($"{file} has no record for {name}");
            if (Environment.GetEnvironmentVariable(name) is not { Length: > 0 } value) throw new UsageException($"no environment variable {name}, nothing stored");
            changes.Add(KeyKnock.Change.Set(secret, value));
        }
        await Change(o, "kk set", [.. changes]);
        foreach (var c in changes) Console.WriteLine($"stored {c.Name}#{c.Field}");
        return 0;
    }

    static async Task<int> List(Options o)
    {
        var (data, settings) = Open();
        var (owner, _) = await Account(data, settings, o["--as"]);
        using var _1 = owner;
        var names = await Setup.ListSecrets(owner);
        var ask = await Setup.ReadAskRules(owner);
        if (names.Count == 0) Console.WriteLine("No records yet: add one with  kk set <company/service#field>");
        foreach (var name in names)
        {
            var (_, fields) = await Setup.Fields(owner, name);
            Console.WriteLine($"  {name}   {string.Join(", ", fields ?? [])}{(ask.Any(p => Settings.Matches(p, name)) ? "   (asks the owner)" : "")}");
        }
        Console.WriteLine(ask.Count == 0 ? "\nNo record asks the owner. Add a rule with: kk ask add <pattern>" : $"\nAsk the owner for: {string.Join(", ", ask)}");
        return 0;
    }

    static async Task<int> AskRule(Options o)
    {
        switch (o.Positional.FirstOrDefault())
        {
            case null:
                var (data, settings) = Open();
                var (bao, _) = await Account(data, settings, o["--as"]);
                using (bao)
                {
                    var rules = await Setup.ReadAskRules(bao);
                    Console.WriteLine(rules.Count == 0 ? "No record asks the owner." : string.Join('\n', rules));
                }
                return 0;
            case "add" or "remove" when o.Positional.Count == 2:
                var (add, pattern) = (o.Positional[0] == "add", o.Positional[1].Trim());
                await Change(o, $"kk ask {o.Positional[0]}", new Change(add ? ChangeKind.AskAdd : ChangeKind.AskRemove, pattern));
                Console.WriteLine($"{(add ? "added" : "removed")} {pattern}");
                return 0;
            default:
                throw new UsageException("usage: kk ask | kk ask add <pattern> | kk ask remove <pattern>");
        }
    }

    static async Task<int> Client(Options o)
    {
        var (data, _) = Open();
        switch (o.Positional.FirstOrDefault())
        {
            case "list" when o.Positional.Count == 1:
                foreach (var (name, read) in Setup.Clients(data)) Console.WriteLine($"{name}\n  {string.Join("\n  ", read)}");
                return 0;
            case "set" when o.Positional.Count == 2 && o["--read"] != null:
                await Change(o, "kk client set", new Change(ChangeKind.ClientSet, o.Positional[1], Read: o["--read"]!.Split(',')));
                Console.WriteLine($"client {o.Positional[1]} is ready. Use it with --as {o.Positional[1]} or {ClientVariable}={o.Positional[1]}");
                return 0;
            case "remove" when o.Positional.Count == 2:
                await Change(o, "kk client remove", new Change(ChangeKind.ClientRemove, o.Positional[1]));
                Console.WriteLine($"client {o.Positional[1]} removed");
                return 0;
            default:
                throw new UsageException("usage: kk client set <name> --read <company/service,company/*> | kk client list | kk client remove <name>");
        }
    }

    static async Task<int> FirstSetup(Options o)
    {
        var data = new DataFolder();
        var settings = data.LoadSettings();
        settings.BaoPath = Setup.FindBao(o["--bao"] ?? settings.BaoPath);
        if (o["--port"] is { } port) (settings.Port, settings.HookPort) = (int.Parse(port), int.Parse(port) + 2);
        Console.WriteLine($"Data folder: {data.Root}\nOpenBao:     {settings.BaoPath}\n");
        var phrase = Environment.GetEnvironmentVariable(Ask.PhraseVariable) is { Length: > 0 } given ? given : NewPhrase();
        await Setup.Run(data, settings, null, phrase);
        Console.WriteLine($"""

            Done. Now start KeyKnock and add records:  kk set acme/jira-viewer#password
            Then switch on the backups: "Settings..." in the menu of the KeyKnock icon near the clock.
            """);
        return 0;
    }

    static string NewPhrase()
    {
        if (Console.IsInputRedirected) throw new UsageException("no console to show the recovery phrase");
        var phrase = Phrase.New();
        Console.WriteLine($"""

            RECOVERY PHRASE, shown only now:

                {phrase}

            Write it down on paper. It brings everything back from a backup, when this computer or Windows is lost.
            There is no password: KeyKnock opens by itself after you log in to Windows.
            """);
        while (Phrase.Normalize(Ask.Hidden("Type it from your note: ")) != phrase) Console.WriteLine("These are not the same words.");
        return phrase;
    }

    static async Task<int> Backup(Options o)
    {
        var (data, settings) = Open();
        var (bao, _) = await Account(data, settings, o["--as"]);
        using var _1 = bao;
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromMinutes(5) };
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{settings.HookPort}/backup");
        request.Headers.Add(KeyKnockHost.TokenHeader, bao.Token);
        using var response = await http.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode) throw new BaoException(502, text);
        Console.WriteLine(text);
        return 0;
    }

    static async Task<int> Restore(Options o)
    {
        if (o.Positional.Count != 1) throw new UsageException("usage: kk restore <file.kkbackup> [--bao <path to bao.exe>]");
        var data = new DataFolder();
        if (data.IsSetUp) throw new UsageException($"there is a store in {data.Root} already: close KeyKnock and move that folder away first");
        var phrase = Environment.GetEnvironmentVariable(Ask.PhraseVariable) is { Length: > 0 } given ? given
            : Console.IsInputRedirected ? throw new UsageException("no console to ask for the recovery phrase") : Ask.Hidden("Recovery phrase: ");
        await Setup.Restore(data, o["--bao"], o.Positional[0], phrase, null);
        Console.WriteLine($"Restored into {data.Root}. Now start KeyKnock.");
        return 0;
    }

    static async Task<int> Status()
    {
        var data = new DataFolder();
        Console.WriteLine($"Data folder: {data.Root}");
        if (!data.IsSetUp) { Console.WriteLine("Not set up: run 'kk setup'"); return 1; }
        var settings = data.LoadSettings();
        using var bao = new BaoClient(settings.Address);
        var health = await bao.Health();
        Console.WriteLine(health switch { 200 => "OpenBao: running", 0 => "OpenBao: not running (start KeyKnock)", var h => $"OpenBao: not ready ({h})" });
        if (health == 200)
            try
            {
                var (account, _) = await Account(data, settings, null);
                using (account) { var rules = await Setup.ReadAskRules(account); Console.WriteLine($"Asks:    {(rules.Count == 0 ? "nothing" : string.Join(", ", rules))}"); }
            }
            catch (Exception e) when (e is BaoException or UsageException) { Console.WriteLine("Asks:    could not read the rules: " + e.Message); }
        Console.WriteLine($"Clients: {string.Join(", ", Setup.Clients(data).Keys)}");
        Console.WriteLine($"Backups: {(BackupState.Load(data) is { } b ? $"{b.Text(DateTimeOffset.Now)}, into {b.Folder}" : "off")}");
        return health == 200 ? 0 : 1;
    }
}

/// <summary>Options before the positional arguments or between them: flags with a value, and switches.</summary>
sealed class Options
{
    readonly Dictionary<string, string> _values = [];
    readonly HashSet<string> _switches = [];
    public List<string> Positional { get; } = [];

    public Options(string[] args, params string[] withValue)
    {
        for (var i = 0; i < args.Length; i++)
            if (!args[i].StartsWith("--")) Positional.Add(args[i]);
            else if (!withValue.Contains(args[i])) _switches.Add(args[i]);
            else if (++i < args.Length) _values[args[i - 1]] = args[i];
            else throw new UsageException($"{args[i - 1]} needs a value");
    }

    public string? this[string name] => _values.GetValueOrDefault(name);
    public bool Has(string name) => _switches.Contains(name);
}

static class Ask
{
    /// <summary>For scripted setup and tests only. Do not keep the phrase in a file.</summary>
    public const string PhraseVariable = "KEYKNOCK_PHRASE";

    public static string Hidden(string prompt)
    {
        Console.Error.Write(prompt);
        var text = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (text.Length > 0) text.Length--; }
            else if (!char.IsControl(key.KeyChar)) text.Append(key.KeyChar);
        }
        Console.Error.WriteLine();
        return text.ToString();
    }
}

static class Child
{
    public static async Task<int> Run(string[] command, Dictionary<string, string> environment, OutputMask? mask)
    {
        var start = new ProcessStartInfo { UseShellExecute = false, RedirectStandardOutput = mask != null, RedirectStandardError = mask != null };
        var program = command[0];
        // Scripts need their interpreter; everything else Windows starts itself.
        if (program.EndsWith(".sh", StringComparison.OrdinalIgnoreCase))
        {
            var git = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Git", "usr", "bin", "bash.exe");
            start.FileName = File.Exists(git) ? git : "bash";
            start.ArgumentList.Add(program);
        }
        else if (program.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            start.FileName = "powershell";
            foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", program }) start.ArgumentList.Add(a);
        }
        else start.FileName = program;
        foreach (var a in command[1..]) start.ArgumentList.Add(a);
        start.Environment.Remove(Ask.PhraseVariable);
        foreach (var (key, value) in environment) start.Environment[key] = value;

        Process process;
        try { process = Process.Start(start)!; }
        catch (System.ComponentModel.Win32Exception e) { throw new UsageException($"cannot start {program}: {e.Message}"); }
        using (process)
        {
            Console.CancelKeyPress += (_, e) => e.Cancel = true; // the child gets Ctrl+C too and decides itself
            if (mask != null)
                await Task.WhenAll(
                    Pump(process.StandardOutput.BaseStream, Console.OpenStandardOutput(), mask),
                    Pump(process.StandardError.BaseStream, Console.OpenStandardError(), mask.Copy()));
            await process.WaitForExitAsync();
            return process.ExitCode;
        }
    }

    static async Task Pump(Stream from, Stream to, OutputMask mask)
    {
        var buffer = new byte[8192];
        Task<int>? read = null;
        while (true)
        {
            read ??= from.ReadAsync(buffer).AsTask();
            // A prompt without a line end must not wait for more output: after a short silence print what is held back.
            if (mask.HasPending && await Task.WhenAny(read, Task.Delay(150)) != read)
            {
                await Write(to, mask.Flush());
                continue;
            }
            var count = await read;
            read = null;
            if (count == 0) break;
            await Write(to, mask.Process(buffer.AsSpan(0, count)));
        }
        await Write(to, mask.Flush());
    }

    static async Task Write(Stream to, byte[] data)
    {
        if (data.Length == 0) return;
        await to.WriteAsync(data);
        await to.FlushAsync();
    }
}
