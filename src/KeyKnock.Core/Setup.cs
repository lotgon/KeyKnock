using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace KeyKnock;

/// <summary>First setup and the owner's administration: clients, secrets.</summary>
public static partial class Setup
{
    public const string OwnerUser = "owner";
    public const string OwnerPath = "auth/userpass/users/" + OwnerUser;
    /// <summary>The account of the recovery phrase, see <see cref="KeyKnockHost.RecoverOwner"/>.</summary>
    public const string PhraseUser = "phrase";
    public const int MinOwnerPassword = 6;
    public const string PasswordHint = "At least 6 characters, letters and digits mixed at random. A word, a name, a date or only digits are quickly guessed by a thief who copied your files.";
    public const string DownloadPage = "https://github.com/openbao/openbao/releases";

    public static string FindBao(string? given)
    {
        var places = new List<string?> { given, Environment.GetEnvironmentVariable("KEYKNOCK_BAO"), Path.Combine(AppContext.BaseDirectory, "bao.exe") };
        places.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(d => Path.Combine(d, "bao.exe")));
        return places.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p)) is { } found ? Path.GetFullPath(found)
            : throw new FileNotFoundException($"bao.exe not found. Download OpenBao for Windows from {DownloadPage}, check its signature and put bao.exe next to KeyKnock, or pass --bao <path>.");
    }

    public static void CheckOwnerPassword(string password)
    {
        if (password.Length < MinOwnerPassword) throw new ArgumentException($"The owner password must have at least {MinOwnerPassword} characters.");
    }

    internal static (StoreLocks Locks, StoreKey Key, string Account) NewLocks(string phrase, string ownerPassword, string seal)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var (l, account) = Phrase.Lock(phrase, key);
        return (StoreLocks.New(l, ownerPassword, key, seal), new(key, seal), account);
    }

    /// <summary>Creates the store. The owner must have written down the phrase before.</summary>
    /// <param name="ownerPassword">null: none, KeyKnock opens by itself.</param>
    /// <returns>What opens the store, for the <see cref="KeyKnockHost"/> that runs next.</returns>
    public static async Task<StoreKey> Run(DataFolder data, Settings settings, string? ownerPassword, string phrase, CancellationToken ct = default)
    {
        if (ownerPassword != null) CheckOwnerPassword(ownerPassword);
        var password = ownerPassword ?? DataFolder.NewPassword();
        if (data.IsSetUp) throw new InvalidOperationException($"KeyKnock is already set up in {data.Root}");
        if (Directory.Exists(data.BaoData)) throw new InvalidOperationException($"{data.Root} holds an unfinished setup. Move that folder away and run the setup again.");
        settings.BaoPath = FindBao(settings.BaoPath);
        CheckPorts(settings);
        data.Create();
        data.SaveSettings(settings);
        var (locks, key, account) = await Task.Run(() => NewLocks(phrase, password, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant()), ct);
        locks.Save(data);
        if (ownerPassword == null) StoreLocks.OpenByItself(data, key.Key!, password);
        var trayPassword = DataFolder.NewPassword();

        await using var host = new KeyKnockHost(data, settings, key);
        await host.Start(ct);
        var bao = host.Bao;
        if (await bao.Health(ct) != 501) throw new InvalidOperationException("this OpenBao is already initialized");
        var init = await bao.Must(HttpMethod.Put, "sys/init", new { recovery_shares = 1, recovery_threshold = 1 }, ct);
        bao.Token = (string?)init?["root_token"] ?? throw new InvalidOperationException("OpenBao returned no root token");
        // OpenBao's own recovery key is dropped: the recovery phrase does its work, and nobody can make a root token
        await bao.WaitFor([200], TimeSpan.FromSeconds(60), ct);

        await bao.Post("sys/auth/userpass", new { type = "userpass" }, ct);
        await bao.Post($"sys/mounts/{SecretRef.Mount}", new { type = "kv", options = new { version = "2" } }, ct);
        // KeyKnock's own settings that a program must not change without the owner password: the ask rules.
        await bao.Post($"sys/mounts/{RulesMount}", new { type = "kv", options = new { version = "2" } }, ct);
        // These headers are shown in the history as they are, the rest stays out of the audit records.
        await ShowHeaders(bao, ct);

        await TrayPolicy(bao, ct);
        await Policy(bao, "keyknock-owner", """
            path "*" { capabilities = ["create", "read", "update", "patch", "delete", "list", "sudo"] }
            """, ct);
        await bao.Post($"auth/userpass/users/{AccessEvent.TrayUser}", new { password = trayPassword, token_policies = new[] { "keyknock-tray" } }, ct);
        await WriteOwner(bao, password, ct);
        await WritePhraseUser(bao, account, ct);
        // Everything that runs through kk uses this account, so a project needs no setup in the store.
        await WriteClient(bao, data, DefaultClient, ["*"]);

        await bao.Post("auth/token/revoke-self", null, ct);
        bao.Token = null;
        data.SaveSecret("tray", trayPassword);
        return key;
    }

    /// <summary>The owner's account with this password. An owner login (the OpenBao page) lives one hour.</summary>
    public static Task WriteOwner(BaoClient root, string password, CancellationToken ct = default) =>
        root.Post(OwnerPath, new { password, token_policies = new[] { "keyknock-owner" }, token_ttl = "1h", token_max_ttl = "1h" }, ct);

    /// <summary>The account of the recovery phrase: it may write the owner's account and nothing else.</summary>
    public static async Task WritePhraseUser(BaoClient owner, string password, CancellationToken ct = default)
    {
        await Policy(owner, "keyknock-phrase", $$"""path "{{OwnerPath}}" { capabilities = ["create", "update"] }""", ct);
        await owner.Post("auth/userpass/users/" + PhraseUser, new { password, token_policies = new[] { "keyknock-phrase" }, token_ttl = "5m", token_max_ttl = "5m" }, ct);
    }

    static async Task ShowHeaders(BaoClient bao, CancellationToken ct = default)
    {
        foreach (var header in new[] { BaoClient.WhyHeader, BaoClient.ProgramHeader, BaoClient.FolderHeader, BaoClient.ChangeHeader })
            await bao.Post($"sys/config/auditing/request-headers/{header}", new { hmac = false }, ct);
    }

    /// <summary>
    /// KeyKnock's own account carries out the changes the owner allowed. It can write but not read a value,
    /// and the hook refuses its writes unless they belong to an allowed change (see KeyKnockHost).
    /// </summary>
    static Task TrayPolicy(BaoClient bao, CancellationToken ct = default) => Policy(bao, "keyknock-tray", $$"""
        path "sys/storage/raft/snapshot" { capabilities = ["read"] }
        path "{{RulesPath}}" { capabilities = ["create", "read", "update"] }
        path "{{SecretRef.Mount}}/data/*" { capabilities = ["create", "update", "patch"] }
        path "{{SecretRef.Mount}}/subkeys/*" { capabilities = ["read"] }
        path "sys/policies/acl/client-*" { capabilities = ["create", "read", "update", "delete"] }
        path "auth/userpass/users/*" { capabilities = ["create", "update", "delete"] }
        path "{{OwnerPath}}" { capabilities = ["deny"] }
        path "auth/userpass/users/{{PhraseUser}}" { capabilities = ["deny"] }
        path "auth/userpass/users/{{AccessEvent.TrayUser}}" { capabilities = ["deny"] }
        """, ct);

    /// <summary>Whether KeyKnock's account has the rights for changes. Not in a store made before 2026-12-22.</summary>
    public static async Task<bool> MayChange(BaoClient tray)
    {
        var path = SecretRef.Mount + "/data/x";
        var r = await tray.Post("sys/capabilities-self", new { paths = new[] { path } });
        return (r?["data"]?[path] as JsonArray ?? []).Any(c => (string?)c == "patch");
    }

    /// <summary>Brings a store made by an older KeyKnock up to date.</summary>
    public static async Task Update(BaoClient owner, DataFolder data)
    {
        await ShowHeaders(owner);
        await Policy(owner, "client-" + DefaultClient, ClientPolicyText(DefaultClient, ["*"]));
        // owner logins of the oldest stores live a month
        await owner.Post(OwnerPath, new { token_ttl = "1h", token_max_ttl = "1h" });
        await TrayPolicy(owner); // last: MayChange looks at it
    }

    static Task Policy(BaoClient bao, string name, string text, CancellationToken ct = default) =>
        bao.Must(HttpMethod.Put, $"sys/policies/acl/{name}", new { policy = text }, ct);

    // ---- clients -------------------------------------------------------------------------------

    /// <summary>The account kk uses unless --as or KEYKNOCK_CLIENT names another one. It may read every record.</summary>
    public const string DefaultClient = "default";

    static string ClientsFile(DataFolder data) => Path.Combine(data.Root, "clients.json");

    public static string ClientPolicy(string name) => "sys/policies/acl/client-" + name;

    /// <summary>Client name → what it may read. A copy for display; OpenBao enforces its own policy.</summary>
    public static SortedDictionary<string, string[]> Clients(DataFolder data) => File.Exists(ClientsFile(data))
        ? JsonSerializer.Deserialize<SortedDictionary<string, string[]>>(File.ReadAllText(ClientsFile(data))) ?? [] : [];

    /// <summary>Creates a restricted client or replaces what it may read. Each entry is a record name, or a prefix ending with * ("acme/*", "acme/jira-*").</summary>
    public static Task SetClient(BaoClient owner, DataFolder data, string name, IEnumerable<string> read)
    {
        CheckClientName(name);
        return WriteClient(owner, data, name, read);
    }

    static async Task WriteClient(BaoClient owner, DataFolder data, string name, IEnumerable<string> read)
    {
        var paths = CheckReads(read);
        var password = DataFolder.NewPassword();
        await Policy(owner, "client-" + name, ClientPolicyText(name, paths));
        await owner.Post($"auth/userpass/users/{name}", new { password, token_policies = new[] { "client-" + name } });
        data.SaveSecret("client-" + name, password);
        var all = Clients(data);
        all[name] = paths;
        File.WriteAllText(ClientsFile(data), JsonSerializer.Serialize(all, new JsonSerializerOptions { WriteIndented = true }));
    }

    public static string[] CheckReads(IEnumerable<string> read)
    {
        var paths = read.Select(p => p.Trim()).Where(p => p.Length > 0).Distinct().Order().ToArray();
        if (paths.Length == 0) throw new ArgumentException("a client needs at least one record it may read");
        return paths.FirstOrDefault(p => !ReadPath().IsMatch(p)) is { } bad
            ? throw new ArgumentException($"bad record '{bad}': use company/service, or a prefix ending with * such as acme/*") : paths;
    }

    static string ClientPolicyText(string name, IEnumerable<string> paths)
    {
        var policy = new System.Text.StringBuilder();
        foreach (var path in paths)
            // subkeys: the names of the fields without their values, so kk can say what is missing before anything is read
            foreach (var kind in new[] { "data", "subkeys" })
                policy.AppendLine($"path \"{SecretRef.Mount}/{kind}/{path}\" {{ capabilities = [\"read\"] }}");
        // the names of all records, for kk list and kk import
        if (name == DefaultClient) policy.AppendLine($"path \"{SecretRef.Mount}/metadata/*\" {{ capabilities = [\"list\"] }}");
        // Every client may see the ask rules: kk tells the user when a read will wait for the owner.
        policy.AppendLine($"path \"{RulesPath}\" {{ capabilities = [\"read\"] }}");
        return policy.ToString();
    }

    /// <summary>What a client may read according to OpenBao, or null when there is no such client.</summary>
    public static async Task<string[]?> ClientReads(BaoClient bao, string name)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, ClientPolicy(name));
        if (status == 404) return null;
        if (status >= 300) throw new BaoException(status, $"rights of client {name}: {status}");
        return [.. PolicyRead().Matches((string?)body?["data"]?["policy"] ?? "").Select(m => m.Groups[1].Value)];
    }

    /// <summary>Whether everything the entry "wanted" may read is covered by the entry "has".</summary>
    public static bool Covers(string has, string wanted) => has == wanted || (has.EndsWith('*') && wanted.StartsWith(has[..^1]));

    public static async Task RemoveClient(BaoClient owner, DataFolder data, string name)
    {
        CheckClientName(name);
        await owner.Must(HttpMethod.Delete, $"auth/userpass/users/{name}");
        await owner.Must(HttpMethod.Delete, $"sys/policies/acl/client-{name}");
        data.DeleteSecret("client-" + name);
        var all = Clients(data);
        all.Remove(name);
        File.WriteAllText(ClientsFile(data), JsonSerializer.Serialize(all, new JsonSerializerOptions { WriteIndented = true }));
    }

    public static void CheckClientName(string name)
    {
        if (!ClientName().IsMatch(name) || name is OwnerUser or PhraseUser or AccessEvent.TrayUser or DefaultClient)
            throw new ArgumentException($"bad client name '{name}': use lower case letters, digits and '-'; owner, phrase, keyknock and default are taken");
    }

    // ---- ask rules -----------------------------------------------------------------------------

    /// <summary>The mount of KeyKnock's own records. No program may write it.</summary>
    public const string RulesMount = "keyknock";
    public const string RulesPath = RulesMount + "/data/ask";

    /// <summary>The ask rules: records the owner must allow on every read. Empty when none were set.</summary>
    public static async Task<List<string>> ReadAskRules(BaoClient bao, CancellationToken ct = default)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, RulesPath, null, ct);
        // 404 with no error is "no rules yet"; 404 with an error is a store without the keyknock mount
        if (status == 404 && body?["errors"] is not JsonArray { Count: > 0 }) return [];
        if (status >= 300) throw new BaoException(status, $"reading the ask rules: {status}");
        return (body?["data"]?["data"]?["patterns"] as JsonArray ?? []).Select(p => (string?)p ?? "").Where(p => p.Length > 0).ToList();
    }

    public static void CheckAskPattern(string pattern)
    {
        if (!AskPattern().IsMatch(pattern)) throw new ArgumentException($"bad pattern '{pattern}': use a record name, * stands for any text: acme/jira-admin, acme/prod-*, */prod-*");
    }

    /// <summary>Replaces the ask rules.</summary>
    public static Task WriteAskRules(BaoClient owner, IEnumerable<string> patterns) =>
        owner.Post(RulesPath, new { data = new { patterns = patterns.Distinct().ToArray() } });

    // ---- secrets -------------------------------------------------------------------------------

    /// <summary>Names of all records, such as "acme/jira-viewer".</summary>
    public static async Task<List<string>> ListSecrets(BaoClient owner, string folder = "")
    {
        var (status, body) = await owner.Send(new HttpMethod("LIST"), $"{SecretRef.Mount}/metadata/{folder}");
        if (status == 404) return [];
        if (status >= 300) throw new BaoException(status, $"LIST {folder}: {status}");
        var result = new List<string>();
        foreach (var key in (body?["data"]?["keys"] as JsonArray ?? []).Select(k => (string)k!))
            if (key.EndsWith('/')) result.AddRange(await ListSecrets(owner, folder + key));
            else result.Add(folder + key);
        return result;
    }

    /// <summary>The field names of a record, without values: (200, names), (404, null) when there is no such record, (403, null) when the caller may not read it.</summary>
    public static async Task<(int Status, List<string>? Fields)> Fields(BaoClient bao, string record)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, $"{SecretRef.Mount}/subkeys/{record}");
        if (status is 403 or 404) return (status, null);
        if (status >= 300) throw new BaoException(status, $"fields of {record}: {status}");
        return (status, (body?["data"]?["subkeys"] as JsonObject)?.Select(p => p.Key).ToList() ?? []);
    }

    /// <summary>All fields of one secret, or null when there is no such secret.</summary>
    public static async Task<Dictionary<string, string>?> ReadSecret(BaoClient bao, SecretRef secret)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, secret.DataPath);
        if (status == 404) return null;
        if (status >= 300) throw new BaoException(status, $"GET {secret.Name}: {status}");
        return (body?["data"]?["data"] as JsonObject)?.ToDictionary(p => p.Key, p => p.Value?.ToString() ?? "");
    }

    /// <summary>Sets fields of a record and keeps its other fields, without reading any value.</summary>
    public static Task WriteFields(BaoClient bao, string record, IReadOnlyDictionary<string, string> fields, bool isNew) =>
        bao.Must(isNew ? HttpMethod.Post : HttpMethod.Patch, $"{SecretRef.Mount}/data/{record}", new { data = fields });

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,40}\z")] private static partial Regex ClientName();
    [GeneratedRegex(@"^(\*|[a-z0-9][a-z0-9_.-]*(/[a-z0-9][a-z0-9_.-]*)*(/\*|\*)?)\z")] private static partial Regex ReadPath();
    [GeneratedRegex(@"^[a-z0-9_.*-]+(/[a-z0-9_.*-]+)*\z")] private static partial Regex AskPattern();
    [GeneratedRegex(@"^path ""secrets/data/([^""]+)""", RegexOptions.Multiline)] private static partial Regex PolicyRead();
}

/// <summary>
/// A field of a record: "kk:acme/jira-viewer#password", or "kk:acme/gitlab" for the field "value".
/// A record is named by company (or area) and service, with a role when one service has several accounts.
/// </summary>
public sealed partial record SecretRef(string Name, string Field)
{
    public const string Scheme = "kk:", DefaultField = "value", Mount = "secrets";

    public string DataPath => $"{Mount}/data/{Name}";
    /// <summary>The first part of the name: the company or area.</summary>
    public string First => Name[..Name.IndexOf('/')];

    public override string ToString() => Scheme + Name + (Field == DefaultField ? "" : "#" + Field);

    public static SecretRef Parse(string text)
    {
        var m = Format().Match(text.StartsWith(Scheme) ? text[Scheme.Length..] : text);
        return m.Success ? new SecretRef(m.Groups[1].Value, m.Groups[2].Success ? m.Groups[2].Value : DefaultField)
            : throw new FormatException($"bad record name '{text}': use company/service or company/service#field, in lower case, such as acme/jira-viewer#password");
    }

    [GeneratedRegex(@"^([a-z0-9][a-z0-9_.-]*(?:/[a-z0-9][a-z0-9_.-]*)+)(?:#([A-Za-z0-9_.-]+))?$")] private static partial Regex Format();
}
