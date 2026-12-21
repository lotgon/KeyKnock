using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace KeyKnock;

/// <summary>First setup and the owner's administration: clients, secrets.</summary>
public static partial class Setup
{
    public const string OwnerUser = "owner";
    public const string DownloadPage = "https://github.com/openbao/openbao/releases";

    public static string FindBao(string? given)
    {
        var places = new List<string?> { given, Environment.GetEnvironmentVariable("KEYKNOCK_BAO"), Path.Combine(AppContext.BaseDirectory, "bao.exe") };
        places.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(d => Path.Combine(d, "bao.exe")));
        return places.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p)) is { } found ? Path.GetFullPath(found)
            : throw new FileNotFoundException($"bao.exe not found. Download OpenBao for Windows from {DownloadPage}, check its signature and put bao.exe next to KeyKnock, or pass --bao <path>.");
    }

    /// <summary>Creates the store. Returns the recovery key, which the owner must keep away from this computer.</summary>
    public static async Task<string> Run(DataFolder data, Settings settings, string ownerPassword, CancellationToken ct = default)
    {
        if (data.IsSetUp) throw new InvalidOperationException($"KeyKnock is already set up in {data.Root}");
        if (Directory.Exists(data.BaoData)) throw new InvalidOperationException($"{data.Root} holds an unfinished setup. Move that folder away and run the setup again.");
        settings.BaoPath = FindBao(settings.BaoPath);
        data.Create();
        data.SaveSettings(settings);
        data.SaveSecret("seal", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant());
        var trayPassword = DataFolder.NewPassword();

        await using var host = new KeyKnockHost(data, settings);
        await host.Start(ct);
        var bao = host.Bao;
        if (await bao.Health(ct) != 501) throw new InvalidOperationException("this OpenBao is already initialized");
        var init = await bao.Must(HttpMethod.Put, "sys/init", new { recovery_shares = 1, recovery_threshold = 1 }, ct);
        bao.Token = (string?)init?["root_token"] ?? throw new InvalidOperationException("OpenBao returned no root token");
        var recovery = (string?)(init!["recovery_keys_base64"] as JsonArray)?.FirstOrDefault() ?? throw new InvalidOperationException("OpenBao returned no recovery key");
        await bao.WaitFor([200], TimeSpan.FromSeconds(60), ct);

        await bao.Post("sys/auth/userpass", new { type = "userpass" }, ct);
        await bao.Post($"sys/mounts/{SecretRef.Mount}", new { type = "kv", options = new { version = "2" } }, ct);
        // KeyKnock's own settings that a program must not change without the owner password: the ask rules.
        await bao.Post($"sys/mounts/{RulesMount}", new { type = "kv", options = new { version = "2" } }, ct);
        // These headers are shown in the history as they are, the rest stays out of the audit records.
        foreach (var header in new[] { BaoClient.WhyHeader, BaoClient.ProgramHeader, BaoClient.FolderHeader })
            await bao.Post($"sys/config/auditing/request-headers/{header}", new { hmac = false }, ct);

        await Policy(bao, "keyknock-tray", $$"""
            path "sys/storage/raft/snapshot" { capabilities = ["read"] }
            path "{{RulesPath}}" { capabilities = ["read"] }
            """, ct);
        await Policy(bao, "keyknock-owner", """
            path "*" { capabilities = ["create", "read", "update", "patch", "delete", "list", "sudo"] }
            """, ct);
        await bao.Post($"auth/userpass/users/{AccessEvent.TrayUser}", new { password = trayPassword, token_policies = new[] { "keyknock-tray" } }, ct);
        // an owner login lives one hour: the owner session (OwnerSession)
        await bao.Post($"auth/userpass/users/{OwnerUser}", new { password = ownerPassword, token_policies = new[] { "keyknock-owner" }, token_ttl = "1h", token_max_ttl = "1h" }, ct);
        // Everything that runs through kk uses this account, so a project needs no setup in the store.
        await WriteClient(bao, data, DefaultClient, ["*"]);

        await bao.Post("auth/token/revoke-self", null, ct);
        bao.Token = null;
        data.SaveSecret("tray", trayPassword);
        return recovery;
    }

    static Task Policy(BaoClient bao, string name, string text, CancellationToken ct = default) =>
        bao.Must(HttpMethod.Put, $"sys/policies/acl/{name}", new { policy = text }, ct);

    // ---- clients -------------------------------------------------------------------------------

    /// <summary>The account kk uses unless --as or KEYKNOCK_CLIENT names another one. It may read every record.</summary>
    public const string DefaultClient = "default";

    static string ClientsFile(DataFolder data) => Path.Combine(data.Root, "clients.json");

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
        var paths = read.Select(p => p.Trim()).Where(p => p.Length > 0).Distinct().Order().ToArray();
        if (paths.Length == 0) throw new ArgumentException("a client needs at least one record it may read");
        var policy = new System.Text.StringBuilder();
        foreach (var path in paths)
        {
            if (!ReadPath().IsMatch(path)) throw new ArgumentException($"bad record '{path}': use company/service, or a prefix ending with * such as acme/*");
            // subkeys: the names of the fields without their values, so kk can say what is missing before anything is read
            foreach (var kind in new[] { "data", "subkeys" })
                policy.AppendLine($"path \"{SecretRef.Mount}/{kind}/{path}\" {{ capabilities = [\"read\"] }}");
        }
        // Every client may see the ask rules: kk tells the user when a read will wait for the owner.
        policy.AppendLine($"path \"{RulesPath}\" {{ capabilities = [\"read\"] }}");
        var password = DataFolder.NewPassword();
        await Policy(owner, "client-" + name, policy.ToString());
        await owner.Post($"auth/userpass/users/{name}", new { password, token_policies = new[] { "client-" + name } });
        data.SaveSecret("client-" + name, password);
        var all = Clients(data);
        all[name] = paths;
        File.WriteAllText(ClientsFile(data), JsonSerializer.Serialize(all, new JsonSerializerOptions { WriteIndented = true }));
    }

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

    static void CheckClientName(string name)
    {
        if (!ClientName().IsMatch(name) || name is OwnerUser or AccessEvent.TrayUser or DefaultClient)
            throw new ArgumentException($"bad client name '{name}': use lower case letters, digits and '-'; owner, keyknock and default are taken");
    }

    // ---- ask rules -----------------------------------------------------------------------------

    /// <summary>The mount of KeyKnock's own records. Only the owner may write it.</summary>
    public const string RulesMount = "keyknock";
    const string RulesPath = RulesMount + "/data/ask";

    /// <summary>The ask rules: records the owner must allow on every read. Empty when none were set.</summary>
    public static async Task<List<string>> ReadAskRules(BaoClient bao, CancellationToken ct = default)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, RulesPath, null, ct);
        // 404 with no error is "no rules yet"; 404 with an error is a store without the keyknock mount
        if (status == 404 && body?["errors"] is not JsonArray { Count: > 0 }) return [];
        if (status >= 300) throw new BaoException(status, $"reading the ask rules: {status}");
        return (body?["data"]?["data"]?["patterns"] as JsonArray ?? []).Select(p => (string?)p ?? "").Where(p => p.Length > 0).ToList();
    }

    /// <summary>Replaces the ask rules. Needs the owner.</summary>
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

    /// <summary>Sets one field and keeps the other fields of the secret.</summary>
    public static async Task WriteSecret(BaoClient owner, SecretRef secret, string value)
    {
        var fields = await ReadSecret(owner, secret) ?? [];
        fields[secret.Field] = value;
        await owner.Post(secret.DataPath, new { data = fields });
    }

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,40}$")] private static partial Regex ClientName();
    [GeneratedRegex(@"^(\*|[a-z0-9][a-z0-9_.-]*(/[a-z0-9][a-z0-9_.-]*)*(/\*|\*)?)$")] private static partial Regex ReadPath();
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
