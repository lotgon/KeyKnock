using System.Text;

namespace KeyKnock;

/// <summary>
/// The second kind of backup: all secrets in a KeePass file. KeePassXC or any other KeePass app opens it with the recovery
/// phrase, so a mistake in KeyKnock or a broken OpenBao can not take the secrets away.
/// </summary>
/// <param name="Phrase">The recovery phrase, encrypted with the store key: the file needs the words themselves, every night.</param>
public sealed record ReadableCopy(byte[] Phrase)
{
    static readonly byte[] Bound = "KEYKNOCK-READABLE-1"u8.ToArray();

    public static ReadableCopy New(string phrase, byte[] storeKey) => new(Aes.Encrypt(storeKey, Encoding.UTF8.GetBytes(KeyKnock.Phrase.Normalize(phrase)), Bound));

    /// <summary>The password of the file.</summary>
    public string Open(byte[] storeKey) => Encoding.UTF8.GetString(Aes.Decrypt(storeKey, Phrase, Bound)
        ?? throw new InvalidDataException("KeyKnock can not open the phrase for the readable copy. Switch the copy off and on in the settings."));

    /// <summary>
    /// The entries of the file. "acme/jira-viewer" is the entry "jira-viewer" in the group "acme"; user, password and url
    /// go where every KeePass app shows them, the other fields keep their names.
    /// </summary>
    public static List<KeePassEntry> Entries(IEnumerable<(string Record, IReadOnlyDictionary<string, string> Fields)> records)
    {
        var entries = new List<KeePassEntry>();
        foreach (var (record, fields) in records.OrderBy(r => r.Record, StringComparer.Ordinal))
        {
            var path = record.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var result = new Dictionary<string, string> { ["Title"] = path.Length > 0 ? path[^1] : record };
            var notes = new StringBuilder("KeyKnock: " + record);
            foreach (var (standard, names) in Standard)
                if (names.FirstOrDefault(fields.ContainsKey) is { } name)
                {
                    result[standard] = fields[name];
                    notes.Append($"\n{standard}: field {name}");
                }
            var placed = Standard.Select(s => s.Names.FirstOrDefault(fields.ContainsKey)).ToHashSet();
            foreach (var (field, value) in fields.Where(f => !placed.Contains(f.Key)).OrderBy(f => f.Key, StringComparer.Ordinal))
            {
                // a field called "Title" or "Notes" must not replace the one of KeePass
                var key = KeePassFile.Clean(field);
                while (key is "Title" or "UserName" or "Password" or "URL" or "Notes" || result.ContainsKey(key)) key = "field " + key;
                result[key] = value;
            }
            result["Notes"] = notes.ToString();
            entries.Add(new(path.Length > 0 ? path[..^1] : [], result));
        }
        return entries;
    }

    static readonly (string KeePass, string[] Names)[] Standard = [("UserName", ["user", "username", "login"]), ("Password", ["password", SecretRef.DefaultField]), ("URL", ["url"])];
}
