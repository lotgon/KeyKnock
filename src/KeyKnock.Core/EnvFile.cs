using System.Text;
using System.Text.RegularExpressions;

namespace KeyKnock;

/// <summary>A variable of a KEY=VALUE file with the comment that explains it.</summary>
public sealed record EnvLine(string Key, string Value, string Comment = "")
{
    /// <summary>The record field it points to, or null for a plain value.</summary>
    public SecretRef? Secret => Value.StartsWith(SecretRef.Scheme) ? SecretRef.Parse(Value) : null;
}

/// <summary>
/// Reads KEY=VALUE files: a project's old .env, or keyknock.env, the committed list of the variables a
/// project may use, with record names instead of secret values.
/// </summary>
public static partial class EnvFile
{
    public const string DefaultName = "keyknock.env";

    public const string Header = """
        # keyknock.env: the variables this project may use. No values: each person's KeyKnock gives their own.
        # Run programs with: kk run -- <program>. See every variable and whether it is set up here: kk vars

        """;

    public static List<EnvLine> Read(string file) => Parse(File.ReadAllText(file));

    /// <summary>The variables in file order. A comment is the block of # lines right above a variable, and the text after " #" on its line.</summary>
    public static List<EnvLine> Parse(string text)
    {
        var result = new List<EnvLine>();
        var comment = new List<string>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim().TrimStart('\ufeff');
            if (line.Length == 0) { comment.Clear(); continue; }
            if (line[0] == '#') { comment.Add(line.TrimStart('#').Trim()); continue; }
            if (ParseLine(line) is { } e)
            {
                var all = string.Join(" ", comment.Append(e.Comment).Where(c => c.Length > 0));
                result.Add(e with { Comment = all });
            }
            comment.Clear();
        }
        return result;
    }

    /// <summary>One KEY=VALUE line, or null when the line is something else.</summary>
    public static EnvLine? ParseLine(string line)
    {
        line = line.Trim().TrimStart('\ufeff');
        if (line.StartsWith("export ")) line = line[7..].TrimStart();
        var at = line.IndexOf('=');
        if (at <= 0) return null;
        var key = line[..at].Trim();
        if (!Key().IsMatch(key)) return null;
        var value = line[(at + 1)..].Trim();
        var comment = "";
        if (value.Length >= 2 && value[0] is '"' or '\'' && value.IndexOf(value[0], 1) is var close and > 0)
        {
            var rest = value[(close + 1)..].Trim();
            if (rest.StartsWith('#')) comment = rest.TrimStart('#').Trim();
            value = value[1..close];
        }
        else if (value.IndexOf(" #", StringComparison.Ordinal) is var c and >= 0)
        {
            comment = value[(c + 2)..].Trim();
            value = value[..c].TrimEnd();
        }
        return new EnvLine(key, value, comment);
    }

    /// <summary>
    /// Copies a file line by line and lets <paramref name="replace"/> give a new value for a variable
    /// (null keeps the line as it is). Comments, empty lines and order stay.
    /// </summary>
    public static string Rewrite(string text, Func<EnvLine, string?> replace)
    {
        var output = new StringBuilder();
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            var e = raw.TrimStart().StartsWith('#') ? null : ParseLine(raw);
            var value = e == null ? null : replace(e);
            if (value == null) output.Append(raw).Append('\n');
            else output.Append(e!.Key).Append('=').Append(value).Append(e.Comment.Length > 0 ? "  # " + e.Comment : "").Append('\n');
        }
        return output.ToString().TrimEnd('\n') + "\n";
    }

    /// <summary>Lines whose value can not be moved safely. They are named by number only: such a line may be a part of a secret.</summary>
    public static List<string> UnclearLines(string text)
    {
        var result = new List<string>();
        var number = 0;
        foreach (var raw in text.Split('\n'))
        {
            number++;
            var line = raw.Trim().TrimStart('\ufeff');
            if (line.Length == 0 || line[0] == '#') continue;
            if (ParseLine(line) is not { } e) { result.Add($"line {number} is not NAME=VALUE"); continue; }
            var value = line[(line.IndexOf('=') + 1)..].Trim();
            if (value.Length == 0 || value[0] is not ('"' or '\'' or '`')) continue;
            var close = value.IndexOf(value[0], 1);
            if (close < 0) { result.Add($"line {number} opens a quote that it does not close"); break; } // the next lines belong to the value
            var rest = value[(close + 1)..].Trim();
            if (rest.Length > 0 && rest[0] != '#') result.Add($"line {number} goes on after the closing quote");
            else if (value[0] == '`') result.Add($"line {number} has a value in ` quotes");
            else if (value[0] == '"' && value[..close].Contains('\\') && LooksSecret(e.Key)) result.Add($"line {number} has a backslash in double quotes, which programs read in different ways");
        }
        return result;
    }

    /// <summary>True when the name says the value is a password, a token or a key.</summary>
    public static bool LooksSecret(string key) => SecretWord().IsMatch(key);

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
    public byte[] Process(ReadOnlySpan<byte> chunk) => Mask(chunk, wait: true);

    /// <summary>The end of the data, or a pause in it: nothing is waited for any more.</summary>
    public byte[] Flush() => Mask([], wait: false);

    byte[] Mask(ReadOnlySpan<byte> chunk, bool wait)
    {
        byte[] data = [.. _pending, .. chunk];
        var output = new MemoryStream(data.Length);
        var i = 0;
        while (i < data.Length)
        {
            var rest = data.AsSpan(i);
            byte[]? whole = null;
            var partial = false;
            foreach (var secret in _secrets)
            {
                if (rest.Length < secret.Length && secret.AsSpan().StartsWith(rest)) partial = true;
                else if (whole == null && rest.StartsWith(secret)) whole = secret;
            }
            // first: a short secret can be the start of a longer one, whose end would be printed
            if (partial && wait) break;
            if (whole == null) { output.WriteByte(data[i++]); continue; }
            output.Write(Stars);
            i += whole.Length;
        }
        _pending = data[i..];
        return output.ToArray();
    }
}
