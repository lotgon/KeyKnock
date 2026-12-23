using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace KeyKnock;

public sealed class Settings
{
    public int Port { get; set; } = 8200;
    public int HookPort { get; set; } = 8202;
    public string BaoPath { get; set; } = "";
    public int AnswerSeconds { get; set; } = 60;
    public string Address => $"http://127.0.0.1:{Port}";

    /// <summary>An ask rule: a record name, or a pattern where * stands for any text ("acme/prod-*", "*/jira-admin"). The rules live in OpenBao, see <see cref="Setup.ReadAskRules"/>.</summary>
    public static bool Matches(string pattern, string record) =>
        Regex.IsMatch(record, "^" + string.Join(".*", pattern.Split('*').Select(Regex.Escape)) + "$");
}

/// <summary>Everything KeyKnock keeps on disk. The folder is readable by the owner, Administrators and SYSTEM only.</summary>
public sealed class DataFolder
{
    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public string Root { get; }
    public string BaoData => Path.Combine(Root, "openbao");
    public string BaoConfig => Path.Combine(Root, "openbao.hcl");
    public string HistoryFile => Path.Combine(Root, "history.jsonl");
    public string LogFile => Path.Combine(Root, "openbao-server.log");
    /// <summary>KeyKnock's own log (see <see cref="Log"/>); OpenBao's output is in <see cref="LogFile"/>.</summary>
    public string AppLogFile => Path.Combine(Root, "keyknock.log");
    public string SettingsFile => Path.Combine(Root, "settings.json");

    public DataFolder(string? root = null)
    {
        Root = Path.GetFullPath(root ?? Default);
    }

    public static string Default => Environment.GetEnvironmentVariable("KEYKNOCK_DATA") is { Length: > 0 } d
        ? d : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".keyknock");

    public bool IsSetUp => File.Exists(Secret("tray"));

    public void Create()
    {
        // an empty folder made by somebody else has their access rights; one that holds something stays
        try { if (new DirectoryInfo(Root) is { Exists: true, LinkTarget: null } there && !there.EnumerateFileSystemInfos().Any()) there.Delete(); }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { } // then it is used as it is
        if (Directory.Exists(Root)) return;
        var rights = new DirectorySecurity();
        rights.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var who in new IdentityReference[] {
            WindowsIdentity.GetCurrent().User!,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
            rights.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(Root).Create(rights);
    }

    public Settings LoadSettings() =>
        File.Exists(SettingsFile) ? JsonSerializer.Deserialize<Settings>(File.ReadAllText(SettingsFile)) ?? new() : new();

    public void SaveSettings(Settings s) => File.WriteAllText(SettingsFile, JsonSerializer.Serialize(s, Json));

    // Keys and credentials are encrypted for this Windows user, so a copied file is useless elsewhere.
    string Secret(string name) => Path.Combine(Root, "keys", name + ".bin");

    public bool HasSecret(string name) => File.Exists(Secret(name));

    public void SaveSecret(string name, string value)
    {
        Directory.CreateDirectory(Path.Combine(Root, "keys"));
        // the new value completely or the old one, also after a crash
        using (var f = new FileStream(Secret(name) + ".new", FileMode.Create, FileAccess.Write))
        {
            f.Write(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
            f.Flush(flushToDisk: true);
        }
        File.Move(Secret(name) + ".new", Secret(name), true);
    }

    public string LoadSecret(string name) =>
        Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(Secret(name)), null, DataProtectionScope.CurrentUser));

    public void DeleteSecret(string name) => File.Delete(Secret(name));

    /// <summary>The names of all saved keys and credentials.</summary>
    public IEnumerable<string> Secrets() => Directory.GetFiles(Path.Combine(Root, "keys"), "*.bin").Select(f => Path.GetFileNameWithoutExtension(f)!);

    public IEnumerable<string> Clients() => Directory.Exists(Path.Combine(Root, "keys"))
        ? Directory.GetFiles(Path.Combine(Root, "keys"), "client-*.bin").Select(f => Path.GetFileNameWithoutExtension(f)["client-".Length..]).Order()
        : [];

    public static string NewPassword() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
}
