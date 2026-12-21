namespace KeyKnock;

/// <summary>
/// KeyKnock's own log, keyknock.log in the data folder: what it started, what failed and why.
/// Never a secret value: only texts written here and exception messages, which carry no values.
/// </summary>
public static class Log
{
    const long MaxSize = 2_000_000;
    static readonly Lock Gate = new();
    static string? _file;

    public static string? File => _file;

    /// <summary>Starts writing to keyknock.log in this folder; the previous file is kept as keyknock.log.old when large.</summary>
    public static void Open(DataFolder data)
    {
        lock (Gate)
        {
            _file = data.AppLogFile;
            try
            {
                // the folder is made with its own access rights: only this Windows user, SYSTEM and administrators
                data.Create();
                if (System.IO.File.Exists(_file) && new FileInfo(_file).Length > MaxSize) System.IO.File.Move(_file, _file + ".old", true);
            }
            catch (IOException) { }
        }
    }

    public static void Info(string text) => Write("INFO ", text);
    public static void Warn(string text) => Write("WARN ", text);
    public static void Error(string text, Exception? x = null) => Write("ERROR", x == null ? text : $"{text}\n{x}");

    static void Write(string level, string text)
    {
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {level} [{Environment.CurrentManagedThreadId}] {text.Replace("\n", "\n    ")}{Environment.NewLine}";
        lock (Gate)
        {
            if (_file == null) return;
            try { System.IO.File.AppendAllText(_file, line); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
