using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace KeyKnock;

/// <summary>Who asked for what and when, one JSON object per line.</summary>
public sealed class History(string file)
{
    static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    readonly Lock _lock = new();

    /// <summary>Throws when the line can not be saved; then the secret must not be given out.</summary>
    public void Add(AccessEvent e)
    {
        var line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(e, Json) + "\n");
        lock (_lock)
        {
            using var f = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read);
            f.Write(line);
            f.Flush(flushToDisk: true);
        }
    }

    /// <summary>Newest first.</summary>
    public List<AccessEvent> Last(int count)
    {
        if (!File.Exists(file)) return [];
        using var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var r = new StreamReader(f);
        var last = new Queue<string>();
        while (r.ReadLine() is { } line) { last.Enqueue(line); if (last.Count > count) last.Dequeue(); }
        var result = new List<AccessEvent>();
        foreach (var line in last)
            try { if (JsonSerializer.Deserialize<AccessEvent>(line, Json) is { } e) result.Add(e); } catch (JsonException) { }
        result.Reverse();
        return result;
    }
}
