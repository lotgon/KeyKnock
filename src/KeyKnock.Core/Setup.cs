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
        foreach (var group in settings.Groups)
            await bao.Post($"sys/mounts/{group.Name}", new { type = "kv", options = new { version = "2" } }, ct);
        // These two headers are shown in the history as they are, the rest stays out of the audit records.
        foreach (var header in new[] { BaoClient.WhyHeader, BaoClient.ProgramHeader })
            await bao.Post($"sys/config/auditing/request-headers/{header}", new { hmac = false }, ct);

        await Policy(bao, "keyknock-tray", """
            path "sys/storage/raft/snapshot" { capabilities = ["read"] }
            """, ct);
        await Policy(bao, "keyknock-owner", """
            path "*" { capabilities = ["create", "read", "update", "patch", "delete", "list", "sudo"] }
            """, ct);
        await bao.Post($"auth/userpass/users/{AccessEvent.TrayUser}", new { password = trayPassword, token_policies = new[] { "keyknock-tray" } }, ct);
        await bao.Post($"auth/userpass/users/{OwnerUser}", new { password = ownerPassword, token_policies = new[] { "keyknock-owner" } }, ct);


        await bao.Post("auth/token/revoke-self", null, ct);
        bao.Token = null;
        data.SaveSecret("tray", trayPassword);
        return recovery;
    }

    static Task Policy(BaoClient bao, string name, string text, CancellationToken ct = default) =>
        bao.Must(HttpMethod.Put, $"sys/policies/acl/{name}", new { policy = text }, ct);

    // ---- clients -------------------------------------------------------------------------------

    static string ClientsFile(DataFolder data) => Path.Combine(data.Root, "clients.json");

    /// <summary>Client name → what it may read. A copy for display; OpenBao enforces its own policy.</summary>
    public static SortedDictionary<string, string[]> Clients(DataFolder data) => File.Exists(ClientsFile(data))
        ? JsonSerializer.Deserialize<SortedDictionary<string, string[]>>(File.ReadAllText(ClientsFile(data))) ?? [] : [];

    /// <summary>Creates the client or replaces what it may read. Each entry is "group/path" or "group/folder/*".</summary>
    public static async Task SetClient(BaoClient owner, DataFolder data, Settings settings, string name, IEnumerable<string> read)
    {
        if (!ClientName().IsMatch(name) || name is OwnerUser or AccessEvent.TrayUser) throw new ArgumentException($"bad client name '{name}': use lower case letters, digits and '-'");
        var paths = read.Select(p => p.Trim()).Where(p => p.Length > 0).Distinct().Order().ToArray();
        var policy = new System.Text.StringBuilder();
        foreach (var path in paths)
        {
            if (!ReadPath().IsMatch(path)) throw new ArgumentException($"bad path '{path}': use group/name or group/folder/*");
            var slash = path.IndexOf('/');
            _ = settings.Groups.FirstOrDefault(g => g.Name == path[..slash]) ?? throw new ArgumentException($"no group '{path[..slash]}', there are: {string.Join(", ", settings.Groups.Select(g => g.Name))}");
            policy.AppendLine($"path \"{path[..slash]}/data/{path[(slash + 1)..]}\" {{");
            policy.AppendLine("  capabilities = [\"read\"]");
            policy.AppendLine("}");
        }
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
        if (!ClientName().IsMatch(name) || name is OwnerUser or AccessEvent.TrayUser) throw new ArgumentException($"bad client name '{name}'");
        await owner.Must(HttpMethod.Delete, $"auth/userpass/users/{name}");
        await owner.Must(HttpMethod.Delete, $"sys/policies/acl/client-{name}");
        data.DeleteSecret("client-" + name);
        var all = Clients(data);
        all.Remove(name);
        File.WriteAllText(ClientsFile(data), JsonSerializer.Serialize(all, new JsonSerializerOptions { WriteIndented = true }));
    }

    // ---- secrets -------------------------------------------------------------------------------

    /// <summary>Names of all secrets of a group, as "group/path".</summary>
    public static async Task<List<string>> ListSecrets(BaoClient owner, string group, string folder = "")
    {
        var (status, body) = await owner.Send(new HttpMethod("LIST"), $"{group}/metadata/{folder}");
        if (status == 404) return [];
        if (status >= 300) throw new BaoException(status, $"LIST {group}/{folder}: {status}");
        var result = new List<string>();
        foreach (var key in (body?["data"]?["keys"] as JsonArray ?? []).Select(k => (string)k!))
            if (key.EndsWith('/')) result.AddRange(await ListSecrets(owner, group, folder + key));
            else result.Add($"{group}/{folder}{key}");
        return result;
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
    [GeneratedRegex(@"^[a-z0-9_-]+(/[A-Za-z0-9_.-]+)*/([A-Za-z0-9_.-]+|\*)$")] private static partial Regex ReadPath();
}

/// <summary>Where a secret lives: "kk:group/path" or "kk:group/path#field".</summary>
public sealed partial record SecretRef(string Group, string Path, string Field)
{
    public const string Scheme = "kk:", DefaultField = "value";

    public string Name => $"{Group}/{Path}";
    public string DataPath => $"{Group}/data/{Path}";

    public override string ToString() => Scheme + Name + (Field == DefaultField ? "" : "#" + Field);

    public static SecretRef Parse(string text)
    {
        var m = Format().Match(text.StartsWith(Scheme) ? text[Scheme.Length..] : text);
        return m.Success ? new SecretRef(m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Success ? m.Groups[3].Value : DefaultField)
            : throw new FormatException($"bad secret name '{text}': use group/name or group/name#field");
    }

    [GeneratedRegex(@"^([a-z0-9_-]+)/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)(?:#([A-Za-z0-9_.-]+))?$")] private static partial Regex Format();
}
