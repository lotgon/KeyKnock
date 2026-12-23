using System.Diagnostics;
using System.Text;
using Microsoft.Win32;

namespace KeyKnock;

/// <summary>
/// The second kind of backup: all secrets as plain text in a 7z archive. It opens with 7-Zip and the recovery phrase,
/// so a mistake in KeyKnock or a broken OpenBao can not take the secrets away.
/// </summary>
/// <param name="Phrase">The recovery phrase, encrypted with the store key: 7-Zip needs the words themselves, every night.</param>
public sealed record ReadableCopy(byte[] Phrase)
{
    static readonly byte[] Bound = "KEYKNOCK-READABLE-1"u8.ToArray();

    public static ReadableCopy New(string phrase, byte[] storeKey) => new(Aes.Encrypt(storeKey, Encoding.UTF8.GetBytes(KeyKnock.Phrase.Normalize(phrase)), Bound));

    /// <summary>The password of the archive.</summary>
    public string Open(byte[] storeKey) => Encoding.UTF8.GetString(Aes.Decrypt(storeKey, Phrase, Bound)
        ?? throw new InvalidDataException("KeyKnock can not open the phrase for the archive. Switch the readable copy off and on in the settings."));

    /// <summary>The text of the archive: one line for a field, the value as it is.</summary>
    public static string Text(IEnumerable<(string Record, IReadOnlyDictionary<string, string> Fields)> records, DateTimeOffset time)
    {
        var text = new StringBuilder();
        text.Append($"# All secrets of KeyKnock, {time.LocalDateTime:yyyy-MM-dd HH:mm}\n# company/service#field=value. A value of several lines stands between <<< and >>>.\n");
        foreach (var (record, fields) in records.OrderBy(r => r.Record, StringComparer.Ordinal))
        {
            text.Append('\n');
            foreach (var (field, value) in fields.OrderBy(f => f.Key, StringComparer.Ordinal))
                text.Append(value.AsSpan().IndexOfAny('\r', '\n') >= 0 ? $"{record}#{field}=<<<\n{value}\n>>>\n" : $"{record}#{field}={value}\n");
        }
        return text.ToString();
    }
}

/// <summary>Runs the installed 7-Zip. Neither the password nor the content is ever on the command line or in a file.</summary>
public static class SevenZip
{
    static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    /// <summary>7z.exe where an administrator installed it, or null. Not from PATH: it gets all secrets.</summary>
    public static string? Find()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\7-Zip");
        return new[] { key?.GetValue("Path64") as string, key?.GetValue("Path") as string,
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "7-Zip"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "7-Zip") }
            .Where(p => !string.IsNullOrEmpty(p)).Select(p => Path.Combine(p!, "7z.exe")).FirstOrDefault(File.Exists);
    }

    /// <summary>Makes an archive with one file. The names in it are encrypted too.</summary>
    public static async Task Create(string exe, string archive, string name, string password, byte[] content, CancellationToken ct)
    {
        using var run = new Run(exe, ["a", "-t7z", "-mhe=on", "-p", "-si" + name, archive], ct);
        // 7-Zip reads the password and the content from the same input. The content must not come before the password
        // is read, or a part of it is lost: 7-Zip ends the line of its question when it has the password.
        var output = run.Process.StandardOutput;
        var said = new StringBuilder();
        var buffer = new char[1024];
        async Task Until(Func<string, bool> heard)
        {
            while (!heard(said.ToString()))
            {
                var n = await output.ReadAsync(buffer, run.Token);
                if (n == 0) throw new IOException("7-Zip did not ask for the password: " + await run.Errors);
                said.Append(buffer, 0, n);
            }
        }
        const string Question = "Enter password";
        await Until(s => s.IndexOf(Question, StringComparison.Ordinal) is >= 0 and var at && s.IndexOf(':', at) > 0);
        await run.Send(Encoding.UTF8.GetBytes(password + "\n"));
        await Until(s => s.IndexOf('\n', s.IndexOf(Question, StringComparison.Ordinal)) > 0);
        await run.Send(content);
        run.Process.StandardInput.Close();
        await output.ReadToEndAsync(run.Token);
        await run.End();
    }

    /// <summary>The content of the archive. A wrong password is an <see cref="IOException"/>.</summary>
    public static async Task<byte[]> Read(string exe, string archive, string password, CancellationToken ct)
    {
        using var run = new Run(exe, ["x", "-so", "-y", archive], ct);
        await run.Send(Encoding.UTF8.GetBytes(password + "\n"));
        run.Process.StandardInput.Close();
        using var content = new MemoryStream();
        await run.Process.StandardOutput.BaseStream.CopyToAsync(content, run.Token);
        await run.End();
        return content.ToArray();
    }

    sealed class Run : IDisposable
    {
        readonly CancellationTokenSource _limit;
        public Process Process { get; }
        public Task<string> Errors { get; }
        public CancellationToken Token => _limit.Token;

        public Run(string exe, string[] args, CancellationToken ct)
        {
            _limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _limit.CancelAfter(Limit);
            var start = new ProcessStartInfo(exe)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
            };
            foreach (var arg in (string[])["-bd", "-sccUTF-8", .. args]) start.ArgumentList.Add(arg);
            Process = Process.Start(start) ?? throw new IOException("7-Zip did not start.");
            Errors = Process.StandardError.ReadToEndAsync(CancellationToken.None);
        }

        public async Task Send(byte[] bytes)
        {
            var input = Process.StandardInput.BaseStream;
            try { await input.WriteAsync(bytes, Token); await input.FlushAsync(Token); }
            catch (IOException) { throw new IOException("7-Zip stopped: " + await Errors); }
        }

        public async Task End()
        {
            await Process.WaitForExitAsync(Token);
            if (Process.ExitCode != 0) throw new IOException($"7-Zip failed, code {Process.ExitCode}: {(await Errors).Trim()}");
        }

        public void Dispose()
        {
            try { if (!Process.HasExited) Process.Kill(); } catch (Exception x) when (x is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            Process.Dispose();
            _limit.Dispose();
        }
    }
}
