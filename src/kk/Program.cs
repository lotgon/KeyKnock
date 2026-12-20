using System.Diagnostics;
using System.Text.Json.Nodes;
using KeyKnock;

return await Cli.Run(args);

sealed class UsageException(string message) : Exception(message);
sealed class RefusedException(string message) : Exception(message);

static class Cli
{
    const string Help = """
        kk: the command line of KeyKnock

          kk run [--as <client>] [--why "<text>"] [--only NAME,NAME] [--file keyknock.env] [--no-mask] -- <program> [args]
                 Starts the program with the secrets named in keyknock.env. Secret values in its output become ***.
          kk import <.env file> --group <group> --as <client> [--prefix <folder>] [--out keyknock.env]
                 Moves the passwords of a .env file into KeyKnock and writes keyknock.env. A value that is
                 already stored is not stored again: the new project points to the same secret.
          kk set <group/name[#field]>      Stores a value: typed hidden, or read from a pipe.
          kk list                          Names of all secrets, no values.
          kk client set <name> --read <group/name,group/folder/*>    Creates a client or replaces what it may read.
          kk client list | kk client remove <name>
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
                "import" => await Import(new Options(args[1..], "--group", "--as", "--prefix", "--out")),
                "set" => await Set(new Options(args[1..])),
                "list" => await List(),
                "client" => await Client(new Options(args[1..], "--read")),
                "setup" => await FirstSetup(new Options(args[1..], "--bao", "--port")),
                "status" => await Status(),
                _ => Fail(Help, 2),
            };
        }
        catch (UsageException e) { return Fail(e.Message, 2); }
        catch (Exception e) when (e is ArgumentException or FormatException or InvalidOperationException or IOException) { return Fail(e.Message, 2); }
        catch (RefusedException e) { return Fail(e.Message, 5); }
        catch (BaoException e) when (e.Status == 500) { return Fail("OpenBao refused the request: it could not report it to KeyKnock. Is KeyKnock running?", 3); }
        catch (BaoException e) { return Fail(e.Message, 3); }
        catch (HttpRequestException) { return Fail("no connection: start KeyKnock first", 3); }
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

    static async Task<BaoClient> Owner(Settings settings)
    {
        var bao = new BaoClient(settings.Address) { Program = "kk" };
        try { await bao.Login(Setup.OwnerUser, Ask.Password("Owner password: ")); }
        catch (BaoException e) when (e.Status == 400) { throw new RefusedException("wrong owner password"); }
        return bao;
    }

    // ---- run -----------------------------------------------------------------------------------

    static async Task<int> RunProgram(string[] args)
    {
        var split = Array.IndexOf(args, "--");
        if (split < 0 || split == args.Length - 1) throw new UsageException("usage: kk run [options] -- <program> [args]");
        var options = new Options(args[..split], "--as", "--why", "--only", "--file");
        var command = args[(split + 1)..];
        var (data, settings) = Open();

        var file = options["--file"] ?? EnvFile.DefaultName;
        if (!File.Exists(file)) throw new UsageException($"no {file} in this folder: create it with 'kk import', or name it with --file");
        var entries = EnvFile.Read(file);
        var client = options["--as"] ?? entries.LastOrDefault(e => e.Key == EnvFile.ClientKey).Value
            ?? throw new UsageException($"no client: add {EnvFile.ClientKey}=<name> to {file} or pass --as <name>");
        if (!data.HasSecret("client-" + client)) throw new UsageException($"no client '{client}' on this computer: create it with 'kk client set {client} --read ...'");
        var only = options["--only"]?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var name in only ?? [])
            if (!entries.Any(e => e.Key == name)) throw new UsageException($"no {name} in {file}");

        using var bao = new BaoClient(settings.Address) { Why = options["--why"], Program = Path.GetFileName(command[0]) };
        await bao.Login(client, data.LoadSecret("client-" + client));
        var environment = new Dictionary<string, string>();
        var secrets = new List<string>();
        foreach (var (key, value) in entries.Where(e => e.Key != EnvFile.ClientKey))
        {
            if (!value.StartsWith(SecretRef.Scheme)) { environment[key] = value; continue; }
            if (only != null && !only.Contains(key)) continue;
            environment[key] = await Fetch(bao, settings, client, SecretRef.Parse(value));
            secrets.Add(environment[key]);
        }
        return await Child.Run(command, environment, options.Has("--no-mask") ? null : new OutputMask(secrets));
    }

    static async Task<string> Fetch(BaoClient bao, Settings settings, string client, SecretRef secret)
    {
        var request = bao.Send(HttpMethod.Get, secret.DataPath);
        // OpenBao holds the answer while KeyKnock asks the owner.
        if (settings.Groups.Any(g => g.Ask && g.Name == secret.Group) && await Task.WhenAny(request, Task.Delay(1000)) != request)
            Console.Error.WriteLine($"kk: {secret.Name} needs the owner's permission, waiting for the answer...");
        var (status, body) = await request;
        if (status == 403) throw new RefusedException($"client '{client}' may not read {secret.Name}");
        if (status == 404) throw new UsageException($"no secret {secret.Name}");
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
        return (string?)body?["data"]?["data"]?[secret.Field] ?? throw new UsageException($"{secret.Name} has no field '{secret.Field}'");
    }

    // ---- import --------------------------------------------------------------------------------

    static async Task<int> Import(Options o)
    {
        if (o.Positional.Count != 1 || o["--group"] == null || o["--as"] == null) throw new UsageException("usage: kk import <.env file> --group <group> --as <client> [--prefix <folder>] [--out keyknock.env]");
        var (data, settings) = Open();
        var source = Path.GetFullPath(o.Positional[0]);
        var target = Path.GetFullPath(o["--out"] ?? Path.Combine(Path.GetDirectoryName(source)!, EnvFile.DefaultName));
        if (File.Exists(target)) throw new UsageException($"{target} already exists");
        var group = settings.Groups.FirstOrDefault(g => g.Name == o["--group"]) ?? throw new UsageException($"no group '{o["--group"]}', there are: {string.Join(", ", settings.Groups.Select(g => g.Name))}");
        var folder = o["--prefix"] is { Length: > 0 } p ? p.Trim('/') + "/" : "";

        using var owner = await Owner(settings);
        owner.Why = "kk import: looking for values that are already stored";
        // value → where it already lives, so that one password is kept once however many projects use it
        var stored = new Dictionary<string, SecretRef>();
        var taken = new HashSet<string>();
        foreach (var g in settings.Groups)
            foreach (var name in await Setup.ListSecrets(owner, g.Name))
            {
                taken.Add(name);
                foreach (var (field, value) in await Setup.ReadSecret(owner, SecretRef.Parse(name)) ?? [])
                    stored.TryAdd(value, SecretRef.Parse($"{name}#{field}"));
            }

        var lines = new List<KeyValuePair<string, string>>();
        var create = new List<(SecretRef Where, string Value)>();
        var report = new List<string>();
        var conflicts = new List<string>();
        foreach (var (key, value) in EnvFile.Read(source))
        {
            if (key == EnvFile.ClientKey) continue;
            if (value.StartsWith("encrypted:")) { report.Add($"  {key}: skipped, the value is encrypted by another tool"); continue; }
            if (value.Length == 0 || !EnvFile.LooksSecret(key)) { lines.Add(new(key, value)); report.Add($"  {key}: not a secret, kept as it is"); continue; }
            if (stored.TryGetValue(value, out var same))
            {
                lines.Add(new(key, same.ToString()));
                report.Add($"  {key}: already stored as {same.Name}, shared");
                continue;
            }
            var where = SecretRef.Parse($"{group.Name}/{folder}{key.ToLowerInvariant().Replace('_', '-')}");
            if (taken.Contains(where.Name)) { conflicts.Add($"  {key}: {where.Name} already holds another value"); continue; }
            taken.Add(where.Name);
            stored[value] = where;
            create.Add((where, value));
            lines.Add(new(key, where.ToString()));
            report.Add($"  {key}: stored as {where.Name}");
        }
        if (conflicts.Count > 0)
            throw new UsageException("nothing was changed, these names are taken:\n" + string.Join('\n', conflicts) + "\nRun again with --prefix <project name>.");

        owner.Why = "kk import " + Path.GetFileName(source);
        foreach (var (where, value) in create) await owner.Post(where.DataPath, new { data = new Dictionary<string, string> { [where.Field] = value } });
        var client = o["--as"]!;
        var read = Setup.Clients(data).GetValueOrDefault(client, []).Concat(lines.Where(l => l.Value.StartsWith(SecretRef.Scheme)).Select(l => SecretRef.Parse(l.Value).Name));
        await Setup.SetClient(owner, data, settings, client, read);
        File.WriteAllText(target, EnvFile.Write(client, lines));

        Console.WriteLine(string.Join('\n', report));
        Console.WriteLine($"\nWritten {target} (no values inside, safe to commit).");
        Console.WriteLine($"Check the project with 'kk run -- <program>', then delete {source} yourself.");
        return 0;
    }

    // ---- owner commands ------------------------------------------------------------------------

    static async Task<int> Set(Options o)
    {
        if (o.Positional.Count != 1) throw new UsageException("usage: kk set <group/name[#field]>");
        var (_, settings) = Open();
        var secret = SecretRef.Parse(o.Positional[0]);
        if (settings.Groups.All(g => g.Name != secret.Group)) throw new UsageException($"no group '{secret.Group}'");
        var value = Console.IsInputRedirected ? (await Console.In.ReadToEndAsync()).TrimEnd('\r', '\n') : Ask.Hidden($"Value of {secret.Name}: ");
        if (value.Length == 0) throw new UsageException("empty value, nothing stored");
        using var owner = await Owner(settings);
        owner.Why = "kk set";
        await Setup.WriteSecret(owner, secret, value);
        Console.WriteLine($"stored {secret.Name}");
        return 0;
    }

    static async Task<int> List()
    {
        var (_, settings) = Open();
        using var owner = await Owner(settings);
        foreach (var group in settings.Groups)
        {
            Console.WriteLine($"{group.Name}{(group.Ask ? "   (the owner is asked on every read)" : "")}");
            foreach (var name in await Setup.ListSecrets(owner, group.Name)) Console.WriteLine("  " + name);
        }
        return 0;
    }

    static async Task<int> Client(Options o)
    {
        var (data, settings) = Open();
        switch (o.Positional.FirstOrDefault())
        {
            case "list" when o.Positional.Count == 1:
                foreach (var (name, read) in Setup.Clients(data)) Console.WriteLine($"{name}\n  {string.Join("\n  ", read)}");
                return 0;
            case "set" when o.Positional.Count == 2 && o["--read"] != null:
                using (var owner = await Owner(settings)) await Setup.SetClient(owner, data, settings, o.Positional[1], o["--read"]!.Split(','));
                Console.WriteLine($"client {o.Positional[1]} is ready");
                return 0;
            case "remove" when o.Positional.Count == 2:
                using (var owner = await Owner(settings)) await Setup.RemoveClient(owner, data, o.Positional[1]);
                Console.WriteLine($"client {o.Positional[1]} removed");
                return 0;
            default:
                throw new UsageException("usage: kk client set <name> --read <group/name,group/folder/*> | kk client list | kk client remove <name>");
        }
    }

    static async Task<int> FirstSetup(Options o)
    {
        var data = new DataFolder();
        var settings = data.LoadSettings();
        settings.BaoPath = Setup.FindBao(o["--bao"] ?? settings.BaoPath);
        if (o["--port"] is { } port) (settings.Port, settings.HookPort) = (int.Parse(port), int.Parse(port) + 2);
        Console.WriteLine($"Data folder: {data.Root}\nOpenBao:     {settings.BaoPath}\n");
        Console.WriteLine("Choose the owner password. It is asked when you add or change secrets and clients.");
        var password = Ask.Password("New owner password: ");
        if (password.Length < 10) throw new UsageException("the owner password must have at least 10 characters");
        if (Environment.GetEnvironmentVariable(Ask.PasswordVariable) == null && Ask.Hidden("Once more: ") != password) throw new UsageException("the two passwords differ");
        var recovery = await Setup.Run(data, settings, password);
        Console.WriteLine($"""

            Done. Groups: {string.Join(", ", settings.Groups.Select(g => g.Name + (g.Ask ? " (asks)" : "")))}

            RECOVERY KEY, shown only now:

                {recovery}

            Write it down and keep it away from this computer. With it a new owner password can be made
            if you forget yours. Then start KeyKnock.
            """);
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
        Console.WriteLine($"Groups:  {string.Join(", ", settings.Groups.Select(g => g.Name + (g.Ask ? " (asks)" : "")))}");
        Console.WriteLine($"Clients: {string.Join(", ", Setup.Clients(data).Keys)}");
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
    /// <summary>For scripted setup and tests only. Do not keep the owner password in a file.</summary>
    public const string PasswordVariable = "KEYKNOCK_OWNER_PASSWORD";

    public static string Password(string prompt) => Environment.GetEnvironmentVariable(PasswordVariable) is { Length: > 0 } given ? given
        : Console.IsInputRedirected ? throw new UsageException("no console to ask for the owner password") : Hidden(prompt);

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
        start.Environment.Remove(Ask.PasswordVariable);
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
