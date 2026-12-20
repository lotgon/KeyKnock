using System.Text;
using System.Text.RegularExpressions;

namespace KeyKnock;

/// <summary>Reads KEY=VALUE files: a project's old .env, or keyknock.env with names and places instead of values.</summary>
public static partial class EnvFile
{
    public const string DefaultName = "keyknock.env", ClientKey = "KEYKNOCK_CLIENT";

    public static List<KeyValuePair<string, string>> Read(string file) => Parse(File.ReadAllText(file));

    public static List<KeyValuePair<string, string>> Parse(string text)
    {
        var result = new List<KeyValuePair<string, string>>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim().TrimStart('\ufeff');
            if (line.Length == 0 || line[0] == '#') continue;
            if (line.StartsWith("export ")) line = line[7..].TrimStart();
            var at = line.IndexOf('=');
            if (at <= 0) continue;
            var key = line[..at].Trim();
            if (!Key().IsMatch(key)) continue;
            var value = line[(at + 1)..].Trim();
            if (value.Length >= 2 && value[0] is '"' or '\'' && value[^1] == value[0]) value = value[1..^1];
            else if (value.IndexOf(" #", StringComparison.Ordinal) is var c and >= 0) value = value[..c].TrimEnd();
            result.Add(new(key, value));
        }
        return result;
    }

    /// <summary>True when the name says the value is a password, a token or a key.</summary>
    public static bool LooksSecret(string key) => SecretWord().IsMatch(key);

    public static string Write(string client, IEnumerable<KeyValuePair<string, string>> entries)
    {
        var text = new StringBuilder("# KeyKnock: names and places, no secret values. Run the project with: kk run -- <program>\n");
        text.Append(ClientKey).Append('=').Append(client).Append('\n');
        foreach (var (key, value) in entries)
            text.Append(key).Append('=').Append(value.Contains(' ') || value.Contains('#') ? '"' + value + '"' : value).Append('\n');
        return text.ToString();
    }

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_.]*$")] private static partial Regex Key();
    [GeneratedRegex(@"(^|_)(PASSWORD|PASSWD|PASS|PWD|TOKEN|SECRET|KEY|PAT|CREDENTIALS?)(_|$)", RegexOptions.IgnoreCase)] private static partial Regex SecretWord();
}

/// <summary>Replaces secret values in a program's output with ***. Works on bytes, so the encoding does not matter.</summary>
public sealed class OutputMask
{
    static readonly byte[] Stars = "***"u8.ToArray();
    readonly byte[][] _secrets;
    byte[] _pending = [];

    public OutputMask(IEnumerable<string> secrets)
    {
        // Very short values would hide ordinary text, so they are left alone.
        _secrets = [.. secrets.Where(s => s.Length >= 4).Distinct().Select(Encoding.UTF8.GetBytes).OrderByDescending(b => b.Length)];
    }

    OutputMask(byte[][] secrets) => _secrets = secrets;

    /// <summary>A mask for another stream with the same secrets.</summary>
    public OutputMask Copy() => new(_secrets);

    public bool HasPending => _pending.Length > 0;

    /// <summary>Returns what is safe to print now; the end of the data is kept while it may be the start of a secret.</summary>
    public byte[] Process(ReadOnlySpan<byte> chunk)
    {
        byte[] data = [.. _pending, .. chunk];
        var output = new MemoryStream(data.Length);
        var i = 0;
        while (i < data.Length)
        {
            var rest = data.AsSpan(i);
            var matched = false;
            var partial = false;
            foreach (var secret in _secrets)
            {
                if (rest.StartsWith(secret)) { output.Write(Stars); i += secret.Length; matched = true; break; }
                if (rest.Length < secret.Length && secret.AsSpan().StartsWith(rest)) partial = true;
            }
            if (matched) continue;
            if (partial) break;
            output.WriteByte(data[i++]);
        }
        _pending = data[i..];
        return output.ToArray();
    }

    public byte[] Flush()
    {
        var rest = _pending;
        _pending = [];
        return rest;
    }
}
