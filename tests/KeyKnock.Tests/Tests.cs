using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace KeyKnock.Tests;

public class AccessEventTests
{
    static AccessEvent? Parse(string path, string operation, string response = "{}", string error = "", string user = "userpass-proj") =>
        AccessEvent.FromAudit(JsonNode.Parse($$"""
            {"type":"response","error":"{{error}}","auth":{"display_name":"{{user}}"},
             "request":{"path":"{{path}}","operation":"{{operation}}","remote_port":0,"headers":{"x-keyknock-why":["check%20the%20list"],"x-keyknock-program":["tool.exe"],"x-keyknock-folder":["C%3A%5Cwork%5Cproject-a"]} },
             "response":{{response}} }
            """));

    [Fact]
    public void A_read_names_the_account_the_record_the_program_the_folder_and_the_reason()
    {
        var e = Parse("secrets/data/acme/jira-viewer", "read", """{"data":{"data":{"value":"hmac-sha256:aa"},"metadata":{}}}""")!;
        Assert.Equal((AccessKind.Read, "proj", "acme/jira-viewer", "tool.exe", @"C:\work\project-a", "check the list"), (e.Kind, e.Who, e.Secret, e.Program, e.Folder, e.Why));
    }

    [Fact]
    public void Field_names_without_values_are_not_shown() => Assert.Null(Parse("secrets/subkeys/acme/jira-viewer", "read"));

    [Theory]
    [InlineData("secrets/data/a/b", "read", """{"wrap_info":{"accessor":"abc"}}""", "", AccessKind.Read)]
    [InlineData("secrets/data/a/b", "read", "{}", "1 error occurred: permission denied", AccessKind.Refused)]
    [InlineData("secrets/data/a/b", "read", "{}", "", AccessKind.NotFound)]
    [InlineData("secrets/data/a/b", "create", "{}", "", AccessKind.Write)]
    [InlineData("secrets/metadata/a/b", "delete", "{}", "", AccessKind.Delete)]
    [InlineData("secrets/metadata/", "list", "{}", "permission denied", AccessKind.Refused)]
    [InlineData("sys/policies/acl/x", "update", "{}", "", AccessKind.Admin)]
    [InlineData("keyknock/data/ask", "create", "{}", "", AccessKind.Write)]
    [InlineData("auth/userpass/login/owner", "update", "{}", "invalid username or password", AccessKind.LoginFailed)]
    public void Kinds(string path, string operation, string response, string error, AccessKind kind) =>
        Assert.Equal(kind, Parse(path, operation, response, error)!.Kind);

    [Theory]
    [InlineData("secrets/metadata/", "list")]
    [InlineData("auth/userpass/login/proj", "update")]
    [InlineData("sys/wrapping/unwrap", "update")]
    [InlineData("sys/health", "read")]
    [InlineData("keyknock/data/ask", "read")]
    public void Nothing_to_show(string path, string operation) => Assert.Null(Parse(path, operation));

    [Theory]
    [InlineData("userpass-default", "read", "secrets/data/acme/x", Verdict.Read)]
    [InlineData("userpass-keyknock", "read", "secrets/data/acme/x", Verdict.Read)]
    [InlineData("userpass-owner", "update", "sys/mounts/x", Verdict.Pass)]
    [InlineData("userpass-root", "update", "sys/mounts/x", Verdict.OwnerOnly)]
    [InlineData("root", "update", "sys/mounts/x", Verdict.Root)]
    [InlineData("root", "read", "secrets/data/acme/x", Verdict.Root)]
    [InlineData("", "update", "sys/generate-root/update", Verdict.OwnerOnly)]
    [InlineData("token-owner", "update", "sys/mounts/x", Verdict.OwnerOnly)]
    [InlineData("", "update", "auth/userpass/login/owner", Verdict.Pass)]
    [InlineData("userpass-default", "update", "sys/audit/test", Verdict.OwnerOnly)]
    [InlineData("userpass-default", "create", "secrets/data/acme/x", Verdict.OwnerOnly)]
    [InlineData("userpass-default", "read", "sys/storage/raft/snapshot", Verdict.OwnerOnly)]
    [InlineData("userpass-keyknock", "read", "sys/storage/raft/snapshot", Verdict.Pass)]
    [InlineData("userpass-default", "read", "something/new", Verdict.OwnerOnly)]
    [InlineData("userpass-phrase", "update", "auth/userpass/users/owner", Verdict.OwnerOnly)]
    public void The_gate_knows_what_it_lets_through(string account, string operation, string path, Verdict verdict) =>
        Assert.Equal(verdict, Gate.Judge(account, operation, path));

    [Fact]
    public void A_change_never_prints_its_value() =>
        Assert.DoesNotContain("fake-value", new Change(ChangeKind.Set, "acme/x", "value", "fake-value").ToString());

    [Fact]
    public void Own_requests_of_KeyKnock_are_not_shown() =>
        Assert.Null(Parse("sys/storage/raft/snapshot", "read", user: "userpass-keyknock"));

    [Fact]
    public void A_refused_read_of_the_rules_is_shown_unless_KeyKnock_made_it()
    {
        // KeyKnock retries; its failures go to keyknock.log, not into the history at every retry
        Assert.Null(Parse("keyknock/data/ask", "read", error: "permission denied", user: "userpass-keyknock"));
        Assert.Equal(AccessKind.Refused, Parse("keyknock/data/ask", "read", error: "permission denied")?.Kind);
    }
}

public class OutputMaskTests
{
    static string Run(string[] secrets, params string[] chunks)
    {
        var mask = new OutputMask(secrets);
        var output = new StringBuilder();
        foreach (var chunk in chunks) output.Append(Encoding.UTF8.GetString(mask.Process(Encoding.UTF8.GetBytes(chunk))));
        return output.Append(Encoding.UTF8.GetString(mask.Flush())).ToString();
    }

    [Fact] public void Hides_the_value() => Assert.Equal("login with *** ok", Run(["s3cret-value"], "login with s3cret-value ok"));
    [Fact] public void Hides_a_value_split_between_chunks() => Assert.Equal("a *** b", Run(["s3cret-value"], "a s3cr", "et-va", "lue b"));
    [Fact] public void Keeps_text_that_only_starts_like_the_value() => Assert.Equal("a s3cr b", Run(["s3cret-value"], "a s3cr", " b"));
    [Fact] public void Prefers_the_longer_value() => Assert.Equal("***!", Run(["abcd", "abcdefgh"], "abcdefgh!"));
    [Fact] public void Waits_for_the_longer_value() => Assert.Equal("***!", Run(["abcd", "abcdefgh"], "abcd", "efgh!"));
    [Fact] public void Hides_the_short_value_when_the_longer_one_never_comes() => Assert.Equal(("***", "***e"), (Run(["abcd", "abcdefgh"], "abcd"), Run(["abcd", "abcdefgh"], "abc", "de")));
    [Fact] public void Leaves_very_short_values() => Assert.Equal("abc", Run(["abc"], "abc"));
}

public class EnvFileTests
{
    [Fact]
    public void Parses_what_env_files_usually_hold()
    {
        var entries = EnvFile.Parse("# comment\nexport A=1\nB=\"two words\"\nC='x#y'\nD=plain # note\n\nbad line\nE=\n");
        Assert.Equal([new("A", "1", "comment"), new("B", "two words"), new("C", "x#y"), new("D", "plain", "note"), new("E", "")], entries);
    }

    [Fact]
    public void Keeps_the_comment_right_above_a_variable()
    {
        var entries = EnvFile.Parse("# file header\n\n# Jira of Acme,\n# read-only account\nJIRA_TOKEN=kk:acme/jira-viewer#password  # for reports\nPLAIN=7\n");
        Assert.Equal("Jira of Acme, read-only account for reports", entries[0].Comment);
        Assert.Equal(new SecretRef("acme/jira-viewer", "password"), entries[0].Secret);
        Assert.Equal(("", null), (entries[1].Comment, entries[1].Secret));
    }

    [Fact]
    public void Rewrite_changes_only_the_values_it_is_asked_to()
    {
        var text = "# Jira\r\nJIRA_URL=https://jira.example.com\r\nJIRA_PASSWORD=fake-pass # old one\r\n\r\n# end\r\n";
        var result = EnvFile.Rewrite(text, e => e.Key == "JIRA_PASSWORD" ? "kk:acme/jira-viewer#password" : null);
        Assert.Equal("# Jira\nJIRA_URL=https://jira.example.com\nJIRA_PASSWORD=kk:acme/jira-viewer#password  # old one\n\n# end\n", result);
    }

    [Fact]
    public void Lines_that_can_not_be_moved_are_named_by_number_only()
    {
        Assert.Empty(EnvFile.UnclearLines("\ufeff# it's fine\n\nexport A=\"two words\" # note\r\nB='x\\y'\nC=it's\nFOLDER=\"C:\\x\"\nD_KEY=\"\"\n"));
        Assert.Equal(["line 1 is not NAME=VALUE", "line 2 goes on after the closing quote", "line 3 has a backslash in double quotes, which programs read in different ways",
            "line 4 has a value in ` quotes", "line 5 opens a quote that it does not close"],
            EnvFile.UnclearLines("fake body\nA_KEY=\"fake\\\"quote\"\nB_KEY=\"fa\\nke\"\nC=`x`\nD_KEY=\"-----BEGIN\nFAKEBODY==\n-----END\"\n"));
    }

    [Theory]
    [InlineData("JIRA_PASSWORD", true)]
    [InlineData("GITLAB_TOKEN", true)]
    [InlineData("HSM_API_TOKEN_WRITE", true)]
    [InlineData("AWS_SECRET_ACCESS_KEY", true)]
    [InlineData("JIRA_URL", false)]
    [InlineData("KEYBOARD_LAYOUT", false)]
    [InlineData("DB_USER", false)]
    public void Guesses_secrets_by_name(string key, bool secret) => Assert.Equal(secret, EnvFile.LooksSecret(key));

    [Fact]
    public void A_record_name_round_trips()
    {
        Assert.Equal("kk:acme/gitlab", SecretRef.Parse("kk:acme/gitlab").ToString());
        Assert.Equal("kk:acme/jira-viewer#password", SecretRef.Parse("acme/jira-viewer#password").ToString());
        var r = SecretRef.Parse("acme/jira-viewer#password");
        Assert.Equal(("acme/jira-viewer", "password", "acme", "secrets/data/acme/jira-viewer"), (r.Name, r.Field, r.First, r.DataPath));
        Assert.Throws<FormatException>(() => SecretRef.Parse("kk:nocompany"));
        Assert.Throws<FormatException>(() => SecretRef.Parse("kk:Acme/Jira"));
    }

    [Theory]
    [InlineData("acme/jira-admin", "acme/jira-admin", true)]
    [InlineData("acme/jira-admin", "acme/jira-viewer", false)]
    [InlineData("acme/prod-*", "acme/prod-db", true)]
    [InlineData("acme/prod-*", "acme/test-db", false)]
    [InlineData("*/prod-*", "other/prod-db", true)]
    [InlineData("acme/*", "acme/a.b", true)]
    [InlineData("acme/a.b", "acme/axb", false)]
    public void Ask_patterns(string pattern, string record, bool match) => Assert.Equal(match, Settings.Matches(pattern, record));
}

public class BackupTests
{
    static readonly BackupContent Content = new(DateTimeOffset.Now, [1, 2, 3], new() { ["seal"] = "fake-seal" }, new(), "{}");

    [Fact]
    public void The_words_are_clear()
    {
        Assert.True(Phrase.Words.Count > 900);
        Assert.Equal(Phrase.Words.Count, Phrase.Words.Distinct().Count());
        Assert.All(Phrase.Words, w => Assert.Matches("^[a-z]{3,10}$", w));
        Assert.Equal(Phrase.Length, Phrase.New().Split(' ').Length);
        Assert.NotEqual(Phrase.New(), Phrase.New());
        Assert.Equal("one two three", Phrase.Normalize(" One,two\r\n  THREE "));
    }

    [Fact]
    public void Only_the_phrase_opens_it_and_a_changed_file_is_noticed()
    {
        byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
        var (l, account) = Phrase.Lock("one two three", key);
        var file = BackupFile.Write(l, key, Content);
        var opened = Phrase.Open(BackupFile.ReadLock(file), "ONE two  three");
        Assert.Equal(key, opened.Key);
        Assert.Equal(account, opened.Account);
        Assert.Equal("fake-seal", BackupFile.Read(file, key).Keys["seal"]);
        Assert.Throws<WrongPhraseException>(() => Phrase.Open(l, "one two four"));
        foreach (var at in new[] { 0, 30, file.Length / 2, file.Length - 1 })
        {
            var broken = file.ToArray();
            broken[at] ^= 1;
            Assert.Throws<InvalidDataException>(() => BackupFile.Read(broken, key));
        }
        Assert.Throws<InvalidDataException>(() => BackupFile.Read(file[..^10], key));
        Assert.Throws<InvalidDataException>(() => Phrase.Open(l with { MemoryKb = int.MaxValue }, "one two three"));
    }

    /// <summary>The Rust version (rust/) reads and writes the same files. rust/core/tests/files.rs has the other half.</summary>
    [Fact]
    public void Reads_a_backup_and_locks_written_by_the_Rust_version()
    {
        var file = File.ReadAllBytes(Fixture("rust.kkbackup"));
        var (key, _) = Phrase.Open(BackupFile.ReadLock(file), "one two three");
        var content = BackupFile.Read(file, key);
        Assert.Equal([1, 2, 3, 250, 251, 252], content.Snapshot);
        Assert.Equal(("fake-seal \u00fc+/", 8200, "{}"), (content.Keys["seal"], content.Settings.Port, content.Clients));
        Assert.Equal(DateTimeOffset.Parse("2026-05-11T03:00:00+02:00"), content.Time);
        var locks = JsonSerializer.Deserialize<StoreLocks>(File.ReadAllBytes(Fixture("rust-locks.json")))!;
        Assert.Equal("fake-seal \u00fc+/", locks.OpenWithPassword("Pass w\u00f6rd").Seal);
        Assert.Equal(File.ReadAllText(Fixture("rust-account.txt")), Phrase.Open(locks.Phrase, "one two three").Account);
    }

    /// <summary>Makes the files the Rust tests read. Only by hand: set KEYKNOCK_WRITE_FIXTURES=1.</summary>
    [Fact]
    public void Writes_files_for_the_Rust_version()
    {
        if (Environment.GetEnvironmentVariable("KEYKNOCK_WRITE_FIXTURES") != "1") return;
        byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
        var (l, account) = Phrase.Lock("one two three", key);
        File.WriteAllText(Fixture("csharp-account.txt"), account);
        File.WriteAllBytes(Fixture("csharp.kkbackup"), BackupFile.Write(l, key, new(DateTimeOffset.Parse("2026-05-11T03:00:00+02:00"), [1, 2, 3, 250, 251, 252], new() { ["seal"] = "fake-seal \u00fc+/" }, new(), "{}")));
        File.WriteAllText(Fixture("csharp-locks.json"), JsonSerializer.Serialize(StoreLocks.New(l, "Pass w\u00f6rd", key, "fake-seal \u00fc+/")));
    }

    static string Fixture(string name, [System.Runtime.CompilerServices.CallerFilePath] string here = "") =>
        Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "rust", "core", "tests", "exchange", name);

    [Fact]
    public void The_locks_open_with_the_phrase_or_the_password()
    {
        byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
        var locks = StoreLocks.New(Phrase.Lock("one two three", key).Lock, "Pass w0rd", key, "fake-seal");
        foreach (var opened in new[] { locks.OpenWithPassword("Pass w0rd"), locks.OpenWithPhrase("One, two, three") })
        {
            Assert.Equal(key, opened.Key);
            Assert.Equal("fake-seal", opened.Seal);
            Assert.DoesNotContain("fake-seal", opened.ToString());
        }
        // a password is taken as it is
        foreach (var wrong in new[] { "pass w0rd", "Pass  w0rd", "Pass w0rd ", "", "one two three" }) Assert.Throws<WrongPasswordException>(() => locks.OpenWithPassword(wrong));
        Assert.Throws<WrongPhraseException>(() => locks.OpenWithPhrase("Pass w0rd"));
    }

    [Theory]
    [InlineData("2026-05-10 03:00", "2026-05-10 23:00", false)]
    [InlineData("2026-05-10 03:00", "2026-05-11 02:59", false)]
    [InlineData("2026-05-10 03:00", "2026-05-11 03:01", true)]
    [InlineData("2026-05-10 14:00", "2026-05-11 09:00", true)] // was off at night
    [InlineData("2026-05-11 03:05", "2026-05-11 09:00", false)]
    public void It_is_due_once_a_night(string last, string now, bool due) =>
        Assert.Equal(due, KeyKnockHost.IsDue(new("", DateTimeOffset.Parse(last)), DateTimeOffset.Parse(now)));

    [Fact]
    public void A_failed_one_is_tried_again_after_an_hour()
    {
        var now = DateTimeOffset.Parse("2026-05-11 09:00");
        var failed = new BackupState("", now.AddDays(-1), null, now, "no folder");
        Assert.False(KeyKnockHost.IsDue(failed, now.AddMinutes(59)));
        Assert.True(KeyKnockHost.IsDue(failed, now.AddMinutes(60)));
    }

    [Fact]
    public void Old_ones_are_thinned_out()
    {
        var today = new DateOnly(2026, 5, 11);
        // two a day for a year, newest first
        var all = Enumerable.Range(0, 730).Select(i => (File: "f" + i, Day: today.AddDays(-(i / 2)))).ToList();
        var kept = KeyKnockHost.Keep(all, today).Select(f => all.First(a => a.File == f)).ToList();
        Assert.Equal(Enumerable.Range(0, 14).Select(i => "f" + 2 * i), kept.Take(14).Select(k => k.File));
        Assert.InRange(kept.Count, 14 + 5, 14 + 8);
        Assert.InRange(today.DayNumber - kept.Min(k => k.Day).DayNumber, 48, 55);
        // when backups stopped long ago, nothing is left by days alone: see Prune, which runs only after a new one was written
        Assert.Empty(KeyKnockHost.Keep([("old", today.AddDays(-100))], today));
    }
}

/// <summary>Runs against a real OpenBao when bao.exe can be found (KEYKNOCK_BAO, PATH, or next to the tests).</summary>
sealed class BaoFactAttribute : FactAttribute
{
    public BaoFactAttribute()
    {
        try { Setup.FindBao(null); } catch (FileNotFoundException) { Skip = "bao.exe not found: set KEYKNOCK_BAO"; }
    }
}

/// <summary>A class of its own, so that it runs next to the other tests with a real OpenBao: OpenBao needs about 13 seconds for every restore.</summary>
public class BackupWithRealOpenBao
{
    [BaoFact]
    public async Task A_backup_can_be_restored_with_its_phrase()
    {
        var root = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N"));
        string target = Directory.CreateDirectory(Path.Combine(root, "target")).FullName, elsewhere = Path.Combine(root, "elsewhere");
        Settings Free() { var p = Setup.FreePort(); return new() { Port = p, HookPort = p + 2, AnswerSeconds = 5 }; }
        var phrase = Phrase.New();
        try
        {
            var data = new DataFolder(Path.Combine(root, "store"));
            var settings = Free();
            var key = await Setup.Run(data, settings, WithRealOpenBao.OwnerPassword, phrase);
            await using (var host = new KeyKnockHost(data, settings, key))
            {
                var problems = new ConcurrentQueue<string>();
                host.Problem += problems.Enqueue;
                await host.Start();
                using var owner = new BaoClient(settings.Address);
                await owner.Login(Setup.OwnerUser, WithRealOpenBao.OwnerPassword);
                await WithRealOpenBao.WriteWhenReady(owner, "acme/jira#password", "fake-jira-pass");
                await WithRealOpenBao.WriteWhenReady(owner, "acme/gitlab", "fake-gitlab-token");
                await Setup.WriteAskRules(owner, ["acme/prod-*"]);
                await Setup.SetClient(owner, data, "viewer", ["acme/jira"]);

                // off: no backup, and kk says how to switch it on
                Assert.Null(host.Backup);
                await Assert.ThrowsAsync<InvalidOperationException>(() => host.BackupNow());
                await Assert.ThrowsAsync<DirectoryNotFoundException>(() => host.SwitchOnBackups(elsewhere));
                await Assert.ThrowsAsync<ArgumentException>(() => host.SwitchOnBackups(data.Root));
                Assert.Null(host.Backup);

                // while the backup is checked, a program that finds the copy gets no value from it
                using var peek = new CancellationTokenSource();
                var stolen = Task.Run(() => ReadCopy(data, peek.Token));

                // on: the first backup is made and restored for a check at once
                await host.SwitchOnBackups(target);
                peek.Cancel();
                Assert.Equal(["500"], await stolen);
                Assert.NotNull(host.Backup!.Checked);
                Assert.False(host.Backup.IsProblem(DateTimeOffset.Now));
                var file = Assert.Single(Directory.GetFiles(target));
                Assert.False(Directory.Exists(Path.Combine(data.Root, "restore-check")));
                Assert.Equal(200, await host.Bao.Health());

                // nothing secret can be read in the file, and the phrase is stored nowhere
                var text = Encoding.Latin1.GetString(File.ReadAllBytes(file));
                foreach (var secret in new[] { "fake-", "gitlab", key.Seal, Convert.ToHexString(key.Key!), Convert.ToBase64String(key.Key!), data.LoadSecret("tray"), phrase, WithRealOpenBao.OwnerPassword }) Assert.DoesNotContain(secret, text);
                foreach (var name in new[] { "backup.json", "history.jsonl", "settings.json" }) Assert.DoesNotContain(phrase, File.ReadAllText(Path.Combine(data.Root, name)));

                // the target is gone: shown, recorded; when it is back, the next backup clears it
                Directory.Move(target, elsewhere);
                await Assert.ThrowsAsync<DirectoryNotFoundException>(() => host.BackupNow());
                Assert.True(host.Backup.IsProblem(DateTimeOffset.Now));
                Assert.Contains("FAILED", host.Backup.Text(DateTimeOffset.Now));
                Assert.Single(problems);
                Assert.Equal(AccessKind.BackupFailed, host.History.Last(1)[0].Kind);
                Directory.Move(elsewhere, target);
                await host.BackupNow();
                Assert.False(host.Backup.IsProblem(DateTimeOffset.Now));
                Assert.Equal(AccessKind.Backup, host.History.Last(1)[0].Kind);
            }
            var newest = Directory.GetFiles(target).Order().Last();

            // another computer: nothing but the file and the phrase
            var other = new DataFolder(Path.Combine(root, "other"));
            const string newPassword = "k7m2xq";
            await Assert.ThrowsAsync<WrongPhraseException>(() => Setup.Restore(other, null, newest, Phrase.New(), newPassword));
            await Assert.ThrowsAsync<ArgumentException>(() => Setup.Restore(other, null, newest, phrase, "short"));
            Assert.False(Directory.Exists(other.Root));
            var otherKey = await Setup.Restore(other, null, newest, "  " + phrase.ToUpperInvariant().Replace(" ", ",  ") + "\n", newPassword);
            await Assert.ThrowsAsync<InvalidOperationException>(() => Setup.Restore(other, null, newest, phrase, newPassword)); // never over a store
            Assert.Equal(otherKey.Seal, StoreLocks.Load(other).OpenWithPassword(newPassword).Seal);
            var restored = other.LoadSettings();
            await using (var host = new KeyKnockHost(other, restored, otherKey))
            {
                await host.Start();
                Assert.Equal(["acme/prod-*"], host.AskRules);
                Assert.False(host.NeedsUpdate);
                using var client = new BaoClient(restored.Address);
                await client.Login(Setup.DefaultClient, other.LoadSecret("client-default"));
                host.Ask = _ => Task.FromResult(Answer.Once);
                Assert.Equal("fake-gitlab-token", await WithRealOpenBao.Read(client, "acme/gitlab"));
                await client.Login("viewer", other.LoadSecret("client-viewer"));
                Assert.Equal("403", await WithRealOpenBao.Read(client, "acme/gitlab"));
                using var owner = new BaoClient(restored.Address);
                await owner.Login(Setup.OwnerUser, newPassword);
                await Assert.ThrowsAsync<BaoException>(() => owner.Login(Setup.OwnerUser, WithRealOpenBao.OwnerPassword));
                Assert.Equal(["default", "viewer"], Setup.Clients(other).Keys);
                // backups go on with the same phrase, and it still sets a new password
                await host.BackupNow();
                await host.RecoverOwner(phrase, "new-owner-password-for-the-test");
            }
        }
        finally { await WithRealOpenBao.Delete(root); }
    }

    /// <summary>What a program with the password of the default account gets from the copy that is restored for the check.</summary>
    internal static async Task<HashSet<string>> ReadCopy(DataFolder data, CancellationToken ct, string secret = "acme/gitlab")
    {
        var seen = new HashSet<string>();
        while (!ct.IsCancellationRequested)
            try
            {
                var port = System.Text.RegularExpressions.Regex.Match(File.ReadAllText(Path.Combine(data.Root, "restore-check", "openbao.hcl")), @"127\.0\.0\.1:(\d+)").Groups[1].Value;
                using var thief = new BaoClient("http://127.0.0.1:" + port);
                await thief.Login(Setup.DefaultClient, data.LoadSecret("client-default"));
                while (!ct.IsCancellationRequested) seen.Add(await WithRealOpenBao.Read(thief, secret));
            }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException or HttpRequestException or BaoException) { await Task.Delay(5); }
        return seen;
    }
}

/// <summary>In a class of its own to run in parallel.</summary>
public class ReadableCopyTests
{
    [Fact]
    public void Records_become_entries()
    {
        var entries = ReadableCopy.Entries([
            ("b/x/two", new Dictionary<string, string> { ["user"] = "me", ["password"] = "p", ["value"] = "v", ["url"] = "u", ["Password"] = "capital", ["Notes"] = "n", ["key"] = "k" }),
            ("a/one", new Dictionary<string, string> { ["value"] = "" })]);
        Assert.Equal([["a"], ["b", "x"]], entries.Select(e => e.Groups));
        Assert.Equal(new Dictionary<string, string> { ["Title"] = "one", ["Password"] = "", ["Notes"] = "KeyKnock: a/one\nPassword: field value" }, entries[0].Fields);
        Assert.Equal(new Dictionary<string, string>
        {
            ["Title"] = "two", ["UserName"] = "me", ["Password"] = "p", ["URL"] = "u", ["field Password"] = "capital", ["field Notes"] = "n", ["key"] = "k", ["value"] = "v",
            ["Notes"] = "KeyKnock: b/x/two\nUserName: field user\nPassword: field password\nURL: field url",
        }, entries[1].Fields);
    }

    [Fact]
    public void Phrase_is_kept_only_for_the_store_key()
    {
        byte[] key = [.. Enumerable.Repeat((byte)1, 32)], other = [.. Enumerable.Repeat((byte)2, 32)];
        var copy = ReadableCopy.New(" One two,  THREE", key);
        Assert.Equal("one two three", copy.Open(key)); // what the owner types into 7-Zip
        Assert.Throws<InvalidDataException>(() => copy.Open(other));
        Assert.DoesNotContain("two", System.Text.Json.JsonSerializer.Serialize(copy));
    }

    /// <summary>Every kind of text a value can be, and more than one block of the file.</summary>
    internal static List<KeePassEntry> Hard()
    {
        var random = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(900_000));
        return [
            new(["acme"], new Dictionary<string, string> { ["Title"] = "jira <&> \"x\"", ["UserName"] = " me\t", ["Password"] = "пароль ' \" ]]> \0\u0001\r\n end ", ["Notes"] = "line 1\r\nline 2\n" }),
            new(["acme", "deep", "er"], new Dictionary<string, string> { ["Title"] = "same", ["Password"] = random, ["key 🔑"] = "🔑" }),
            new(["acme"], new Dictionary<string, string> { ["Title"] = "same", ["Password"] = "", ["URL"] = "https://x.example.com/?a=1&b=2" }),
            new([], new Dictionary<string, string> { ["Title"] = "at the top", ["Password"] = "last" })];
    }

    static HashSet<string> All(IEnumerable<KeePassEntry> entries) =>
        [.. entries.SelectMany(e => e.Fields.Select(f => System.Text.Json.JsonSerializer.Serialize(new[] { string.Join('/', e.Groups), e.Fields["Title"], f.Key, f.Value })))];

    [Fact]
    public void A_KeePass_file_gives_back_what_it_got()
    {
        const string words = "made up \"пароль\"";
        var hard = Hard();
        var file = KeePassFile.Write("KeyKnock", words, hard, DateTimeOffset.Now);
        // for a look with a KeePass app, see working-rules.md
        if (Environment.GetEnvironmentVariable("KEYKNOCK_TEST_KDBX") is { Length: > 0 } keep) File.WriteAllBytes(keep, file);
        Assert.Equal(All(hard), All(KeePassFile.Read(file, words)));
        Assert.Throws<InvalidDataException>(() => KeePassFile.Read(file, "another password"));
        // a changed byte anywhere is noticed: in the header, its sums, a block, the last block
        foreach (var at in new[] { 0, 14, 60, 200, 240, 400, file.Length / 2, file.Length - 1 })
        {
            var bad = file.ToArray();
            bad[at] ^= 1;
            Assert.Throws<InvalidDataException>(() => KeePassFile.Read(bad, words));
        }
        Assert.Throws<InvalidDataException>(() => KeePassFile.Read(file[..^40], words));
        var text = Encoding.Latin1.GetString(file);
        foreach (var secret in new[] { "jira", "same", "Password", "KeyKnock" }) Assert.DoesNotContain(secret, text);
    }
}

public class ReadableCopyWithRealOpenBao
{
    [BaoFact]
    public Task Every_backup_brings_a_copy_that_opens_without_KeyKnock() => WithStore(async (host, data, owner, target, phrase, text) =>
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => host.SwitchOnReadable(phrase)); // backups first
        await host.SwitchOnBackups(target);
        Assert.Empty(Copies(target));
        foreach (var wrong in new[] { Phrase.New(), WithRealOpenBao.OwnerPassword, "" }) await Assert.ThrowsAsync<WrongPhraseException>(() => host.SwitchOnReadable(wrong));
        Assert.Null(host.Backup!.Readable);
        Assert.Empty(Copies(target));

        // a record with a question is in it too, and nobody is asked: the phrase was the answer
        using var peek = new CancellationTokenSource();
        var stolen = Task.Run(() => BackupWithRealOpenBao.ReadCopy(data, peek.Token, "acme/jira#password"));
        await host.SwitchOnReadable(" " + phrase.ToUpperInvariant());
        peek.Cancel();
        Assert.Equal(["500"], await stolen);
        var first = text(Assert.Single(Copies(target)), phrase);
        Assert.Contains("acme/jira#Password=fake-jira-pass", first);
        Assert.Contains("acme/prod-db#key=fake-line-1\nfake-line-2", first);

        // nothing readable stays behind, and no value or phrase is in the files KeyKnock writes
        Assert.False(Directory.Exists(Path.Combine(data.Root, "restore-check")));
        foreach (var name in new[] { "backup.json", "history.jsonl" })
            foreach (var secret in new[] { "fake-", phrase }) Assert.DoesNotContain(secret, File.ReadAllText(Path.Combine(data.Root, name)));

        // the next backup has the new value; one copy a day stays
        await WithRealOpenBao.WriteWhenReady(owner, "acme/jira#password", "fake-second-pass");
        await Task.Delay(1100);
        // an archive of the version before is thinned out together with the new files
        File.WriteAllText(Copies(target)[0][..^"HHmmss.kdbx".Length] + "000000.7z", "");
        await host.BackupNow();
        Assert.Contains("acme/jira#Password=fake-second-pass", text(Assert.Single(Copies(target)), phrase));

        // switched off: backups go on without it, and the file stays
        await host.SwitchOffReadable();
        var made = Copies(target);
        await host.BackupNow();
        Assert.Equal(made, Copies(target));
        Assert.False(host.Backup.IsProblem(DateTimeOffset.Now));
    });

    internal static string[] Copies(string folder) => [.. Directory.GetFiles(folder, "*-readable-*").Order()];

    /// <summary>A store with two records, one of which is asked about.</summary>
    internal static async Task WithStore(Func<KeyKnockHost, DataFolder, BaoClient, string, string, Func<string, string, List<string>>, Task> test, Action<DataFolder, string>? before = null)
    {
        var root = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N"));
        var port = Setup.FreePort();
        var data = new DataFolder(Path.Combine(root, "store"));
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 2 };
        try
        {
            var phrase = Phrase.New();
            var key = await Setup.Run(data, settings, WithRealOpenBao.OwnerPassword, phrase);
            before?.Invoke(data, Directory.CreateDirectory(Path.Combine(root, "target")).FullName);
            await using var host = new KeyKnockHost(data, settings, key);
            await host.Start();
            using var owner = new BaoClient(settings.Address);
            await owner.Login(Setup.OwnerUser, WithRealOpenBao.OwnerPassword);
            await WithRealOpenBao.WriteWhenReady(owner, "acme/jira#password", "fake-jira-pass");
            await WithRealOpenBao.WriteWhenReady(owner, "acme/prod-db#key", "fake-line-1\nfake-line-2");
            await Setup.WriteAskRules(owner, ["acme/prod-*"]);
            await test(host, data, owner, Directory.CreateDirectory(Path.Combine(root, "target")).FullName, phrase,
                (file, words) => [.. KeePassFile.Read(File.ReadAllBytes(file), words).SelectMany(e => e.Fields.Select(f => $"{string.Join('/', [.. e.Groups, e.Fields["Title"]])}#{f.Key}={f.Value}"))]);
        }
        finally { await WithRealOpenBao.Delete(root); }
    }
}

public class FailingReadableCopyWithRealOpenBao
{
    [BaoFact]
    public Task When_only_the_copy_fails_the_backup_counts() => ReadableCopyWithRealOpenBao.WithStore(async (host, _, _, target, _, _) =>
    {
        // the saved phrase of the copy belongs to another store key
        var error = await Assert.ThrowsAsync<IOException>(() => host.BackupNow());
        Assert.Contains("readable copy", error.Message);
        Assert.True(host.Backup!.IsProblem(DateTimeOffset.Now)); // the owner sees it
        Assert.NotNull(host.Backup.Last);
        Assert.NotNull(host.Backup.Checked);
        Assert.Equal(host.Backup.LastFile, Assert.Single(Directory.GetFiles(target)));

        await host.SwitchOffReadable();
        await host.BackupNow();
        Assert.False(host.Backup.IsProblem(DateTimeOffset.Now));
        Assert.Empty(ReadableCopyWithRealOpenBao.Copies(target));
    }, (data, target) => new BackupState(target, Readable: ReadableCopy.New(Phrase.New(), new byte[32])).Save(data));
}

public class MovedReadableCopyWithRealOpenBao
{
    [BaoFact]
    public Task The_copy_goes_on_in_another_folder_and_with_a_new_phrase() => ReadableCopyWithRealOpenBao.WithStore(async (host, _, _, target, phrase, text) =>
    {
        await host.SwitchOnBackups(target);
        await host.SwitchOnReadable(phrase);
        var second = Directory.CreateDirectory(Path.Combine(target, "second")).FullName;
        await host.SwitchOnBackups(second);
        var old = Assert.Single(ReadableCopyWithRealOpenBao.Copies(second));
        Assert.Contains("acme/jira#Password=fake-jira-pass", text(old, phrase));

        // the new phrase opens the new archive, the old one still opens the old archive
        var newPhrase = Phrase.New();
        await host.SetPhrase(WithRealOpenBao.OwnerPassword, newPhrase);
        await host.BackupNow();
        var made = Assert.Single(ReadableCopyWithRealOpenBao.Copies(second), f => f != old);
        Assert.Contains("acme/jira#Password=fake-jira-pass", text(made, newPhrase));
        Assert.Throws<InvalidDataException>(() => text(made, phrase));
        Assert.Contains("acme/jira#Password=fake-jira-pass", text(old, phrase));
    });
}

public class HangingOpenBaoTests
{
    [System.Runtime.InteropServices.DllImport("ntdll.dll")] static extern int NtSuspendProcess(nint process);

    /// <summary>The real hang can not be made at will: here the process stands still, so it takes connections and never answers.</summary>
    static void Freeze(DataFolder data)
    {
        for (var end = DateTime.UtcNow.AddSeconds(30); DateTime.UtcNow < end; Thread.Sleep(5))
            foreach (var p in System.Diagnostics.Process.GetProcessesByName("bao"))
                using (p)
                    if (ServerOf(data) == p.Id) { Assert.Equal(0, NtSuspendProcess(p.Handle)); return; }
        Assert.Fail("no OpenBao to freeze");
    }

    static int ServerOf(DataFolder data) => CallerProgram.Listeners(data.LoadSettings().Port).SingleOrDefault();

    [BaoFact]
    public async Task OpenBao_that_does_not_answer_is_started_again()
    {
        var port = Setup.FreePort();
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 60 };
        var data = new DataFolder(Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N")));
        try
        {
            var key = await Setup.Run(data, settings, WithRealOpenBao.OwnerPassword, Phrase.New());
            var host = new KeyKnockHost(data, settings, key);
            await using (host)
            {
                var problems = new ConcurrentQueue<string>();
                host.Problem += problems.Enqueue;
                await host.Start();
                using var owner = new BaoClient(settings.Address);
                await owner.Login(Setup.OwnerUser, WithRealOpenBao.OwnerPassword);
                await WithRealOpenBao.WriteWhenReady(owner, "acme/prod-db", "fake-prod-pass");
                await Setup.WriteAskRules(owner, ["*/prod-*"]);
                await host.ReloadAsk();

                // a question that waits for the owner is not a hang
                var asked = new TaskCompletionSource();
                var answer = new TaskCompletionSource<Answer>();
                host.Ask = _ => { asked.SetResult(); return answer.Task; };
                using var client = new BaoClient(settings.Address);
                await client.Login(Setup.DefaultClient, data.LoadSecret("client-default"));
                var read = WithRealOpenBao.Read(client, "acme/prod-db");
                await asked.Task;
                Assert.True(await client.Answers(TimeSpan.FromSeconds(2)));
                answer.SetResult(Answer.Once);
                Assert.Equal("fake-prod-pass", await read);
                Assert.Empty(problems);

                // it hangs: started again, with the same store, and said once
                var before = ServerOf(data);
                Freeze(data);
                Assert.False(await client.Answers(TimeSpan.FromSeconds(1)));
                for (var end = DateTime.UtcNow.AddSeconds(60); problems.IsEmpty && DateTime.UtcNow < end;) await Task.Delay(100);
                Assert.Contains("does not answer", Assert.Single(problems));
                await Task.Delay(1500);
                await host.Bao.WaitFor([200], TimeSpan.FromSeconds(30));
                Assert.NotEqual(before, ServerOf(data));
                host.Ask = _ => Task.FromResult(Answer.Once);
                Assert.Equal("fake-prod-pass", await WithRealOpenBao.Read(client, "acme/prod-db"));
                Assert.Single(problems);
            }

            // it hangs while KeyKnock starts: the start goes on with the next one
            await using (var next = new KeyKnockHost(data, settings, key))
            {
                var start = next.Start();
                await Task.Run(() => Freeze(data));
                await start.WaitAsync(TimeSpan.FromSeconds(75));
                Assert.Equal(["*/prod-*"], next.AskRules);
                Assert.False(next.NeedsUpdate);
            }
        }
        finally { await WithRealOpenBao.Delete(data.Root); }
    }
}

/// <summary>In a class of its own to run in parallel.</summary>
public class BrokenBackupWithRealOpenBao
{
    [BaoFact]
    public async Task A_backup_that_does_not_open_is_noticed()
    {
        var root = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N"));
        var target = Directory.CreateDirectory(Path.Combine(root, "target")).FullName;
        try
        {
            var data = new DataFolder(Path.Combine(root, "store"));
            var port = Setup.FreePort();
            var settings = new Settings { Port = port, HookPort = port + 2 };
            var key = await Setup.Run(data, settings, WithRealOpenBao.OwnerPassword, Phrase.New());
            await using var host = new KeyKnockHost(data, settings, key);
            await host.Start();
            await host.SwitchOnBackups(target);
            // the check finds a backup that does not hold the store: here one whose seal key is another one
            var field = typeof(KeyKnockHost).GetField("_key", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
            field.SetValue(host, key with { Seal = new string('a', 64) });
            await Assert.ThrowsAnyAsync<Exception>(() => host.BackupNow(check: true));
            Assert.True(host.Backup!.IsProblem(DateTimeOffset.Now));
            field.SetValue(host, key);
            Assert.Null(host.Backup.Checked);
            await host.BackupNow(); // checked again, because the last check failed
            Assert.NotNull(host.Backup.Checked);
            Assert.False(host.Backup.IsProblem(DateTimeOffset.Now));
        }
        finally { await WithRealOpenBao.Delete(root); }
    }
}

public class WithRealOpenBao
{
    internal const string OwnerPassword = "owner-password-for-the-test";

    [BaoFact]
    public async Task Records_projects_accounts_and_questions()
    {
        var port = 20000 + Random.Shared.Next(2000) * 10;
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 5 };
        var data = new DataFolder(Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N")));
        var projects = data.Root + "-projects";
        var oldData = Environment.GetEnvironmentVariable("KEYKNOCK_DATA");
        Environment.SetEnvironmentVariable("KEYKNOCK_DATA", data.Root);
        try
        {
            var key = await Setup.Run(data, settings, OwnerPassword, Phrase.New());
            await using var host = new KeyKnockHost(data, settings, key);
            var answers = new ConcurrentQueue<Answer>();
            var problems = new ConcurrentQueue<string>();
            var asked = 0;
            // the first reads are in FirstReadWithRealOpenBao; here only the ask rules count
            host.Ask = q => { if (!q.EveryTime) return Task.FromResult(Answer.Always); asked++; return Task.FromResult(answers.TryDequeue(out var a) ? a : Answer.NoAnswer); };
            host.Problem += problems.Enqueue;
            await host.Start();
            await host.Bao.WaitFor([200], TimeSpan.FromSeconds(30));

            using var owner = new BaoClient(settings.Address);
            await owner.Login(Setup.OwnerUser, OwnerPassword);
            // two accounts of one service, and a token with one value
            await WriteWhenReady(owner, "acme/jira-viewer#url", "https://jira.example.com");
            await WriteWhenReady(owner, "acme/jira-viewer#password", "fake-viewer-pass");
            await WriteWhenReady(owner, "acme/jira-admin#password", "fake-admin-pass");
            await WriteWhenReady(owner, "acme/prod-db#password", "fake-prod-pass");
            await WriteWhenReady(owner, "acme/gitlab", "fake-gitlab-token");

            // a change: the owner sees what it does, KeyKnock does it, no password; it is recorded as a change by who asked
            Assert.Empty(host.AskRules);
            Assert.False(host.NeedsUpdate);
            var questions = new ConcurrentQueue<ChangeQuestion>();
            bool? change = true;
            host.AskChange = q => { questions.Enqueue(q); return Task.FromResult(change); };
            string[] Asked() { Assert.True(questions.TryDequeue(out var q)); Assert.Empty(questions); return [.. q!.Lines.Select(l => $"{(l.Weakens ? "!" : "")}{l.Action}: {l.What}")]; }

            Assert.Equal(0, (await Kk("ask", "add", "acme/jira-admin", "--why", "admin is dangerous")).Code);
            Assert.Equal(["ask me about: acme/jira-admin"], Asked());
            Assert.Equal(0, (await Kk("ask", "add", "*/prod-*")).Code);
            Assert.Equal(0, (await Kk("ask", "add", "acme/to-be-removed")).Code);
            questions.Clear();
            // nothing to change: no question
            Assert.Equal(0, (await Kk("ask", "add", "acme/to-be-removed")).Code);
            Assert.Equal(2, (await Kk("ask", "remove", "acme/no-such-rule")).Code);
            Assert.Empty(questions);
            // no, and no answer: nothing changes
            change = false;
            var denied = await Kk("ask", "remove", "acme/to-be-removed");
            Assert.Equal(5, denied.Code);
            Assert.Contains("the owner denied it", denied.Output);
            Assert.Equal(["!STOP asking me about: acme/to-be-removed"], Asked());
            change = null;
            Assert.Equal(5, (await Kk("ask", "remove", "acme/to-be-removed")).Code);
            Assert.Equal(["acme/jira-admin", "*/prod-*", "acme/to-be-removed"], await host.ReloadAsk());
            change = true;
            Assert.Equal(0, (await Kk("ask", "remove", "acme/to-be-removed")).Code);
            Assert.Equal(["acme/jira-admin", "*/prod-*"], await host.ReloadAsk());
            questions.Clear();
            var changes = host.History.Last(60);
            Assert.Contains(changes, e => (e.Kind, e.Who, e.Secret, e.Why, e.Program) == (AccessKind.Write, Setup.DefaultClient, "keyknock/ask", "admin is dangerous", "kk ask add"));
            Assert.Contains(changes, e => (e.Kind, e.Who, e.Secret) == (AccessKind.AskChange, Setup.DefaultClient, "ask rules"));
            Assert.Contains(changes, e => (e.Kind, e.Who, e.Secret) == (AccessKind.Admin, "ask rules", "removed acme/to-be-removed"));
            Assert.Contains("acme/jira-admin", (await Kk("ask")).Output);

            await Changes_need_the_owner(host, settings, data, owner, projects, questions, Asked, v => change = v);
            asked = 0;
            await ForgetHours(host);

            // two project files that use the same record, with a plain value and comments
            Directory.CreateDirectory(projects);
            var a = Path.Combine(projects, "a.env");
            var b = Path.Combine(projects, "b.env");
            var c = Path.Combine(projects, "c.env");
            File.WriteAllText(a, "# Jira, read-only: reports\nJIRA_URL=kk:acme/jira-viewer#url\nJIRA_TOKEN=kk:acme/jira-viewer#password\nDAYS=7\n");
            File.WriteAllText(b, "TOKEN=kk:acme/jira-viewer#password\nGITLAB_TOKEN=kk:acme/gitlab\n# cleanup script only\nADMIN=kk:acme/jira-admin#password\n");
            File.WriteAllText(c, "CONFLUENCE=kk:acme/confluence#password\nJIRA_USER=kk:acme/jira-viewer#user\n");

            // the default account may see the rules, not change them: OpenBao refuses it before anybody is asked
            using var account = new BaoClient(settings.Address);
            await account.Login(Setup.DefaultClient, data.LoadSecret("client-" + Setup.DefaultClient));
            Assert.Equal(403, (await Assert.ThrowsAsync<BaoException>(() => Setup.WriteAskRules(account, []))).Status);
            Assert.Equal(["acme/jira-admin", "*/prod-*"], await Setup.ReadAskRules(account));

            // checking a project reads no value: nothing in the history, nobody asked
            var lines = Lines(host);
            Assert.Equal([VarState.Present, VarState.Present, VarState.Plain], (await Project.Check(account, host.AskRules, EnvFile.Read(a))).Select(x => x.State));
            var checkB = await Project.Check(account, host.AskRules, EnvFile.Read(b));
            Assert.Equal([(VarState.Present, false), (VarState.Present, false), (VarState.Present, true)], checkB.Select(x => (x.State, x.Asks)));
            Assert.Equal([VarState.MissingRecord, VarState.MissingField], (await Project.Check(account, host.AskRules, EnvFile.Read(c))).Select(x => x.State));
            Assert.Equal((lines, 0), (Lines(host), asked));

            // kk run in both projects with the default account, no client set up: the values reach the program
            Assert.Equal(0, (await Kk("run", "--file", a, "--why", "test a", "--", "cmd", "/c", "if", "%JIRA_TOKEN%%DAYS%==fake-viewer-pass7", "(exit", "0)", "else", "(exit", "1)")).Code);
            // one read for the two variables of one record
            Assert.Equal(lines + 1, Lines(host));
            var read = host.History.Last(1)[0];
            Assert.Equal((AccessKind.Read, Setup.DefaultClient, "acme/jira-viewer", "cmd", Environment.CurrentDirectory, "test a"), (read.Kind, read.Who, read.Secret, read.Program, read.Folder, read.Why));
            Assert.Equal(0, (await Kk("run", "--file", b, "--only", "TOKEN,GITLAB_TOKEN", "--", "cmd", "/c", "if", "%TOKEN%%GITLAB_TOKEN%==fake-viewer-passfake-gitlab-token", "(exit", "0)", "else", "(exit", "1)")).Code);
            Assert.Equal(0, asked);

            // a missing record and a missing field: kk run reads nothing, starts nothing, names the commands
            lines = Lines(host);
            var missing = await Kk("run", "--file", c, "--", "cmd", "/c", "exit", "0");
            Assert.Equal(4, missing.Code);
            Assert.Contains("kk set acme/confluence#password", missing.Output);
            Assert.Contains("kk set acme/jira-viewer#user", missing.Output);
            Assert.Equal(lines, Lines(host));

            // kk vars: names, records, states and comments, never a value
            var vars = await Kk("vars", "--file", b);
            Assert.Equal(0, vars.Code);
            Assert.Contains("acme/jira-admin#password", vars.Output);
            Assert.Contains("set up, asks every time", vars.Output);
            Assert.Contains("cleanup script only", vars.Output);
            Assert.DoesNotContain("fake-", vars.Output);
            Assert.Equal(4, (await Kk("vars", "--file", c)).Code);

            // the admin account asks: nothing without the owner's yes
            string[] admin = ["run", "--file", b, "--only", "ADMIN", "--", "cmd", "/c", "if", "%ADMIN%==fake-admin-pass", "(exit", "0)", "else", "(exit", "1)"];
            Assert.Equal(5, (await Kk(admin)).Code);
            Assert.Equal([AccessKind.NoAnswer, AccessKind.Ask], host.History.Last(2).Select(e => e.Kind));
            answers.Enqueue(Answer.Deny);
            Assert.Contains("the owner denied acme/jira-admin", (await Kk(admin)).Output);
            answers.Enqueue(Answer.Once);
            Assert.Equal(0, (await Kk(admin)).Code);
            Assert.Equal([AccessKind.Read, AccessKind.Allowed, AccessKind.Ask], host.History.Last(3).Select(e => e.Kind));
            Assert.Equal(Environment.CurrentDirectory, host.History.Last(3)[2].Folder);
            Assert.Equal(3, asked);

            // a new rule holds for the very next read: the hook waits for its reload
            await Setup.WriteAskRules(owner, ["acme/jira-admin", "*/prod-*", "acme/gitlab"]);
            Assert.Equal("500", await Read(account, "acme/gitlab"));
            Assert.Equal(4, asked);
            await Setup.WriteAskRules(owner, ["acme/jira-admin", "*/prod-*"]);
            Assert.Equal("fake-gitlab-token", await Read(account, "acme/gitlab"));
            Assert.Equal(4, asked);
            asked = 3;

            // "this record for an hour": not asked again; another record that asks still is
            answers.Enqueue(Answer.SecretForAnHour);
            Assert.Equal("fake-admin-pass", await Read(account, "acme/jira-admin#password"));
            Assert.Equal("fake-admin-pass", await Read(account, "acme/jira-admin#password"));
            Assert.Equal(4, asked);
            Assert.Equal([AccessKind.Read, AccessKind.AllowedByGrant], host.History.Last(2).Select(e => e.Kind));
            Assert.Equal("500", await Read(account, "acme/prod-db#password"));
            Assert.Equal(5, asked);

            // "all of acme/* for an hour" covers every record of the company
            await ForgetHours(host);
            answers.Enqueue(Answer.CompanyForAnHour);
            Assert.Equal("fake-prod-pass", await Read(account, "acme/prod-db#password"));
            Assert.Equal("fake-admin-pass", await Read(account, "acme/jira-admin#password"));
            Assert.Equal(6, asked);
            await ForgetHours(host);
            Assert.Equal("500", await Read(account, "acme/jira-admin#password"));

            // the owner logged in with the owner password and is never asked
            Assert.Equal("fake-admin-pass", await Read(owner, "acme/jira-admin#password"));
            Assert.Equal(7, asked);

            // a restricted client (an AI agent) gets its own list only, and a refusal starts nothing
            await Setup.SetClient(owner, data, "agent", ["acme/gitlab"]);
            Assert.Equal(0, (await Kk("run", "--as", "agent", "--file", b, "--only", "GITLAB_TOKEN", "--", "cmd", "/c", "exit", "0")).Code);
            var refused = await Kk("run", "--as", "agent", "--file", a, "--", "cmd", "/c", "exit", "0");
            Assert.Equal(5, refused.Code);
            Assert.Contains("may not read: acme/jira-viewer", refused.Output);
            using var agent = await Login(settings, data, "agent");
            Assert.Equal("403", await Read(agent, "acme/jira-viewer#password"));
            Assert.Equal(7, asked);

            // OpenBao keeps working after refusals, and no value is in the history
            // (Deleting a mount is not used here: OpenBao sometimes never answers it, see openbao-notes.md.)
            await Write(owner, "other/after-refusals", "fake-after");
            Assert.Equal("fake-after", await Read(owner, "other/after-refusals"));
            Assert.Equal(200, await owner.Health());
            Assert.Empty(problems);
            Assert.DoesNotContain("fake-", File.ReadAllText(data.HistoryFile));
        }
        finally
        {
            Environment.SetEnvironmentVariable("KEYKNOCK_DATA", oldData);
            await Delete(data.Root, projects);
        }
    }

    internal static async Task Delete(params string[] folders)
    {
        foreach (var folder in folders)
            for (var i = 0; i < 20 && Directory.Exists(folder); i++)
                try { Directory.Delete(folder, true); } catch (IOException) { await Task.Delay(200); } catch (UnauthorizedAccessException) { await Task.Delay(200); }
    }

    static async Task Changes_need_the_owner(KeyKnockHost host, Settings settings, DataFolder data, BaoClient owner, string projects,
        ConcurrentQueue<ChangeQuestion> questions, Func<string[]> asked, Action<bool?> answer)
    {
        // kk set: a new record, a second field, a replaced value; the other fields stay
        Environment.SetEnvironmentVariable("KK_TEST_VALUE", "fake-set-1");
        Assert.Equal(0, (await Kk("set", "made/by-click#password", "--from-env", "KK_TEST_VALUE", "--why", "test set")).Code);
        Assert.Equal(["new record: made/by-click#password"], asked());
        Environment.SetEnvironmentVariable("KK_TEST_VALUE", "fake-set-2");
        Assert.Equal(0, (await Kk("set", "made/by-click#user", "--from-env", "KK_TEST_VALUE")).Code);
        Assert.Equal(["new field: made/by-click#user"], asked());
        Assert.Equal(0, (await Kk("set", "made/by-click#password", "--from-env", "KK_TEST_VALUE")).Code);
        Assert.Equal(["replace: made/by-click#password"], asked());
        Assert.Equal(("fake-set-2", "fake-set-2"), (await Read(owner, "made/by-click#password"), await Read(owner, "made/by-click#user")));
        answer(false);
        Environment.SetEnvironmentVariable("KK_TEST_VALUE", "fake-set-3");
        Assert.Equal(5, (await Kk("set", "made/by-click#password", "--from-env", "KK_TEST_VALUE")).Code);
        Assert.Equal(5, (await Kk("set", "made/never", "--from-env", "KK_TEST_VALUE")).Code);
        Environment.SetEnvironmentVariable("KK_TEST_VALUE", null);
        Assert.Equal(("fake-set-2", "404"), (await Read(owner, "made/by-click#password"), await Read(owner, "made/never")));
        questions.Clear();
        answer(true);

        // kk import: one question for the whole file; a value that is stored already is shared; a record that asks is not read
        Directory.CreateDirectory(projects);
        var env = Path.Combine(projects, ".env");
        File.WriteAllText(env, "URL=https://x.example.com\nONE_TOKEN=fake-import-1\nTWO_TOKEN=fake-import-2\nSAME_TOKEN=fake-gitlab-token\n");
        var broken = Path.Combine(projects, "broken.env");
        File.WriteAllText(broken, "A_TOKEN=fake-import-1\nB_KEY=\"-----BEGIN\nFAKEBODY==\n-----END\"\n");
        var refusal = await Kk("import", broken, "--to", "imported", "--out", Path.Combine(projects, "broken-out.env"));
        Assert.Equal(2, refusal.Code);
        Assert.Contains("line 2 opens a quote", refusal.Output);
        Assert.DoesNotContain("FAKEBODY", refusal.Output);
        Assert.Empty(questions);
        Assert.False(File.Exists(Path.Combine(projects, "broken-out.env")));
        var import = await Kk("import", env, "--to", "imported", "--out", Path.Combine(projects, "imported.env"));
        Assert.Equal(0, import.Code);
        Assert.Contains("Not compared", import.Output);
        Assert.Contains("SAME_TOKEN: already stored as acme/gitlab", import.Output);
        Assert.Equal(["new record: imported/one-token#value", "new record: imported/two-token#value"], asked());
        Assert.Equal("fake-import-2", await Read(owner, "imported/two-token"));
        Assert.Contains("imported/one-token", (await Kk("list")).Output);

        // kk set for several variables of a project file: one question; a variable without a value stores nothing
        var many = Path.Combine(projects, "many.env");
        File.WriteAllText(many, "KK_TEST_A=kk:many/one#password\nKK_TEST_B=kk:many/one#user\nKK_TEST_C=kk:many/two\nPLAIN=1\n");
        Environment.SetEnvironmentVariable("KK_TEST_A", "fake-many-a");
        Environment.SetEnvironmentVariable("KK_TEST_B", "fake-many-b");
        Assert.Equal(2, (await Kk("set", "--from-env", "KK_TEST_A,KK_TEST_C", "--file", many)).Code);
        Assert.Equal(2, (await Kk("set", "--from-env", "KK_TEST_A,PLAIN", "--file", many)).Code);
        Assert.Empty(questions);
        Environment.SetEnvironmentVariable("KK_TEST_C", "fake-many-c");
        var set = await Kk("set", "--from-env", "KK_TEST_A,KK_TEST_B,KK_TEST_C", "--file", many);
        foreach (var name in new[] { "KK_TEST_A", "KK_TEST_B", "KK_TEST_C" }) Environment.SetEnvironmentVariable(name, null);
        Assert.Equal(0, set.Code);
        Assert.DoesNotContain("fake-", set.Output);
        Assert.Equal(["new record: many/one#password", "new record: many/one#user", "new record: many/two#value"], asked());
        Assert.Equal(("fake-many-a", "fake-many-b", "fake-many-c"), (await Read(owner, "many/one#password"), await Read(owner, "many/one#user"), await Read(owner, "many/two")));

        // what the owner changes on the OpenBao page while the question is open stays: a yes is about the lines in the window
        var usual = host.AskChange;
        async Task<int> While(Func<Task> meanwhile, params string[] command)
        {
            host.AskChange = async _ => { await meanwhile(); return true; };
            Environment.SetEnvironmentVariable("KK_TEST_VALUE", "fake-late");
            try { return (await Kk(command)).Code; }
            finally { host.AskChange = usual; Environment.SetEnvironmentVariable("KK_TEST_VALUE", null); }
        }
        var rules = await host.ReloadAsk();
        Assert.Equal(0, await While(() => Setup.WriteAskRules(owner, [.. rules, "made/meanwhile"]), "ask", "add", "made/last"));
        Assert.Equal([.. rules, "made/meanwhile", "made/last"], await host.ReloadAsk());
        await Setup.WriteAskRules(owner, rules);
        await host.ReloadAsk();
        Assert.NotEqual(0, await While(() => Write(owner, "made/late#user", "fake-user"), "set", "made/late#password", "--from-env", "KK_TEST_VALUE"));
        Assert.Equal("fake-user", await Read(owner, "made/late#user"));
        Assert.NotEqual(0, await While(() => Write(owner, "made/late#password", "fake-password"), "set", "made/late#password", "--from-env", "KK_TEST_VALUE"));
        Assert.Equal("fake-password", await Read(owner, "made/late#password"));

        // kk leaves no login behind
        async Task<int> LoginCount() => ((System.Text.Json.Nodes.JsonArray)(await owner.Send(new("LIST"), "auth/token/accessors")).Body!["data"]!["keys"]!).Count;
        await Kk("list");
        var logins = await LoginCount();
        for (var i = 0; i < 3; i++) await Kk("list");
        await Kk("run", "--file", many, "--", "cmd", "/c", "exit 0");
        await Kk("run", "--file", many, "--as", "nobody", "--", "cmd", "/c", "exit 0");
        Assert.Equal(logins, await LoginCount());
        questions.Clear();

        // clients: getting more is marked and comes first, getting less is not
        Assert.Equal(0, (await Kk("client", "set", "robot", "--read", "acme/gitlab")).Code);
        Assert.Equal(["new client robot may read: acme/gitlab"], asked());
        Assert.Equal(0, (await Kk("client", "set", "robot", "--read", "acme/gitlab,acme/jira-*")).Code);
        Assert.Equal(["!client robot may read MORE: acme/jira-*"], asked());
        Assert.Equal(0, (await Kk("client", "set", "robot", "--read", "acme/jira-viewer")).Code);
        Assert.Equal(["client robot may read only: acme/jira-viewer"], asked());
        using (var robot = await Login(settings, data, "robot"))
            Assert.Equal(("fake-viewer-pass", "403"), (await Read(robot, "acme/jira-viewer#password"), await Read(robot, "acme/gitlab")));
        Assert.Equal(2, (await Kk("client", "set", "owner", "--read", "*")).Code);
        Assert.Equal(0, (await Kk("client", "remove", "robot")).Code);
        Assert.Equal(["remove the client: robot"], asked());
        Assert.False(data.HasSecret("client-robot"));

        // around kk: no account of a program may write, and KeyKnock's own account may not either without the owner's yes
        using var program = await Login(settings, data, Setup.DefaultClient);
        using var tray = new BaoClient(settings.Address);
        await tray.Login(AccessEvent.TrayUser, data.LoadSecret("tray"));
        var value = new { data = new { value = "fake-attack" } };
        (string Path, object Body)[] attacks =
        [
            ("secrets/data/acme/gitlab", value), ("secrets/data/made/attack", value), (Setup.RulesPath, new { data = new { patterns = Array.Empty<string>() } }),
            (Setup.ClientPolicy("evil"), new { policy = "path \"*\" { capabilities = [\"read\"] }" }),
            ("auth/userpass/users/evil", new { password = "fake-attack-pass", token_policies = new[] { "keyknock-owner" } }),
            ("auth/userpass/users/owner", new { password = "fake-attack-pass" }), ("sys/mounts/evil", new { type = "kv" }),
        ];
        foreach (var (path, body) in attacks)
        {
            Assert.Equal(403, (await program.Send(HttpMethod.Post, path, body)).Status);
            // OpenBao would let the tray account write some of these, the hook does not
            foreach (var number in new[] { null, "0123456789" })
            {
                tray.Change = number;
                Assert.InRange((await tray.Send(HttpMethod.Post, path, body)).Status, 400, 500);
            }
        }
        Assert.Equal(500, (await tray.Send(HttpMethod.Post, "secrets/data/acme/gitlab", value)).Status);
        Assert.Equal(AccessKind.Refused, host.History.Last(1)[0].Kind);
        Assert.Equal("403", await Read(tray, "acme/gitlab")); // it can not read a value at all
        Assert.Equal(("fake-gitlab-token", "404"), (await Read(owner, "acme/gitlab"), await Read(owner, "made/attack")));
        Assert.Equal(["acme/jira-admin", "*/prod-*"], await host.ReloadAsk());
        // a path KeyKnock does not know is refused even when a policy allows it
        await owner.Must(HttpMethod.Put, "sys/policies/acl/loose", new { policy = "path \"*\" { capabilities = [\"create\", \"read\", \"update\", \"list\", \"sudo\"] }" });
        await owner.Post("auth/userpass/users/loose", new { password = "fake-loose-pass", token_policies = new[] { "loose" } });
        using var loose = new BaoClient(settings.Address);
        await loose.Login("loose", "fake-loose-pass");
        foreach (var path in new[] { "sys/mounts", "secrets/config", "sys/policies/acl/keyknock-owner", "sys/storage/raft/snapshot" })
            Assert.Equal(500, (await loose.Send(HttpMethod.Get, path)).Status);
        Assert.Equal(500, (await loose.Send(HttpMethod.Post, "secrets/data/acme/gitlab", value)).Status);
        Assert.Equal(500, (await loose.Send(HttpMethod.Post, "auth/token/create", new { })).Status);
        // another spelling of a path does not get around an ask rule
        foreach (var odd in new[] { "acme/jira-admin/", "acme//jira-admin", "acme/%6Aira-admin", "acme/x/../jira-admin" })
            Assert.Equal(500, (await loose.Send(HttpMethod.Get, "secrets/data/" + odd)).Status);

        // the change request itself: only with a login, and never half checked
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{settings.HookPort}/") };
        async Task<int> Order(string? token, params Change[] changes)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "change") { Content = System.Net.Http.Json.JsonContent.Create(new ChangeOrder("", "", "", changes)) };
            if (token != null) request.Headers.Add(KeyKnockHost.TokenHeader, token);
            using var response = await http.SendAsync(request);
            return (int)response.StatusCode;
        }
        var good = new Change(ChangeKind.Set, "made/order", "value", "fake-order");
        Assert.Equal(401, await Order(null, good));
        Assert.Equal(401, await Order("s.wrong", good));
        Assert.Equal(400, await Order(program.Token));
        Assert.Equal(400, await Order(program.Token, good, new(ChangeKind.Set, "../keyknock/data/ask", "value", "x")));
        Assert.Equal(400, await Order(program.Token, good, new(ChangeKind.ClientSet, "keyknock", Read: ["*"])));
        Assert.Equal(400, await Order(program.Token, good, new(ChangeKind.ClientSet, "evil", Read: ["*\" { }\npath \"x"])));
        Assert.Equal(400, await Order(program.Token, good, good));
        Assert.Empty(questions);
        Assert.Equal("404", await Read(owner, "made/order"));
        // the dangerous line is on top of a mixed list
        answer(false);
        Assert.Equal(403, await Order(program.Token, good, new(ChangeKind.AskRemove, "*/prod-*")));
        Assert.Equal(["!STOP asking me about: */prod-*", "new record: made/order#value"], asked());
        answer(true);

        // a store of an older KeyKnock: reads work, changes want the update, which needs the owner password once
        await owner.Must(HttpMethod.Put, "sys/policies/acl/keyknock-tray", new { policy = $"path \"{Setup.RulesPath}\" {{ capabilities = [\"read\"] }}" });
        await Assert.ThrowsAsync<BaoException>(() => host.SetPhrase("wrong-password", Phrase.New()));
        Assert.False(await host.Tray(Setup.MayChange));
        await host.SetPhrase(OwnerPassword, Phrase.New());
        Assert.False(host.NeedsUpdate);
        Assert.Equal(200, await Order(program.Token, good));
        Assert.Equal("fake-order", await Read(owner, "made/order"));
        questions.Clear();
    }

    static async Task Write(BaoClient owner, string secret, string value)
    {
        var s = SecretRef.Parse(secret);
        var (_, fields) = await Setup.Fields(owner, s.Name);
        await Setup.WriteFields(owner, s.Name, new Dictionary<string, string> { [s.Field] = value }, isNew: fields == null);
    }

    static async Task ForgetHours(KeyKnockHost host)
    {
        foreach (var p in host.Permissions.Where(p => p.Until != null)) await host.TakeBack(p);
    }

    static int Lines(KeyKnockHost host) => host.History.Last(100_000).Count;

    static async Task<BaoClient> Login(Settings settings, DataFolder data, string client)
    {
        var bao = new BaoClient(settings.Address);
        await bao.Login(client, data.LoadSecret("client-" + client));
        return bao;
    }

    /// <summary>Runs a kk command in this process. Its own output is captured; a started program writes to the real console.</summary>
    static async Task<(int Code, string Output)> Kk(params string[] args)
    {
        var output = new StringWriter();
        var (stdout, stderr) = (Console.Out, Console.Error);
        Console.SetOut(output);
        Console.SetError(output);
        try { return (await Cli.Run(args), output.ToString()); }
        finally { Console.SetOut(stdout); Console.SetError(stderr); }
    }

    // A new key-value mount needs a moment before it takes writes.
    internal static async Task WriteWhenReady(BaoClient owner, string secret, string value)
    {
        for (var i = 0; ; i++)
            try { await Write(owner, secret, value); return; }
            catch (BaoException) when (i < 50) { await Task.Delay(200); }
    }

    /// <summary>The value of the field, or the HTTP status when nothing was given.</summary>
    internal static async Task<string> Read(BaoClient client, string secret)
    {
        var s = SecretRef.Parse(secret);
        var (status, body) = await client.Send(HttpMethod.Get, s.DataPath);
        Assert.True(status != 200 || body?["wrap_info"] == null);
        return status == 200 ? (string?)body?["data"]?["data"]?[s.Field] ?? "no value" : status.ToString();
    }
}

/// <summary>In a class of its own to run in parallel.</summary>
public class NoPasswordWithRealOpenBao
{
    const string Password = "k7m2xq";

    /// <summary>What the browser does with the link. null: OpenBao does not take it.</summary>
    internal static async Task<BaoClient?> Follow(Settings settings, string link)
    {
        var page = new BaoClient(settings.Address) { Token = link.Split("wrapped_token=")[1] };
        var (status, body) = await page.Send(HttpMethod.Post, "sys/wrapping/unwrap");
        page.Token = (string?)body?["auth"]?["client_token"];
        return status == 200 ? page : null;
    }

    [BaoFact]
    public async Task The_phrase_is_all_the_owner_has()
    {
        var root = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N"));
        var target = Directory.CreateDirectory(Path.Combine(root, "target")).FullName;
        var port = Setup.FreePort();
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 5 };
        string first = Phrase.New(), second = Phrase.New();
        try
        {
            var data = new DataFolder(Path.Combine(root, "store"));
            var made = await Setup.Run(data, settings, null, first);
            var key = StoreLocks.OpenSaved(data)!;
            Assert.Equal(made.Seal, key.Seal);
            await using (var host = new KeyKnockHost(data, settings, key))
            {
                await host.Start();
                Assert.False(host.HasPassword);
                Assert.False(host.AsksAtStart);

                // the link of the menu logs the owner in, once
                var link = await host.PageLink();
                using (var page = await Follow(settings, link))
                {
                    await WithRealOpenBao.WriteWhenReady(page!, "acme/gitlab", "fake-gitlab-token");
                    Assert.Equal("fake-gitlab-token", await WithRealOpenBao.Read(page!, "acme/gitlab"));
                }
                Assert.Null(await Follow(settings, link));

                // a new phrase without a password: still open, with a new store key
                await host.SetPhrase(null, second);
                var after = StoreLocks.OpenSaved(data)!;
                Assert.Equal(key.Seal, after.Seal);
                Assert.NotEqual(key.Key, after.Key);
                Assert.Equal(StoreLocks.Load(data).OpenWithPhrase(second).Key, after.Key);
                Assert.NotNull(await Follow(settings, await host.PageLink()));
                await host.SwitchOnBackups(target);

                // a password of the owner's own, and none again; wrong words change nothing
                await Assert.ThrowsAsync<WrongPhraseException>(() => host.RecoverOwner(first, Password));
                Assert.False(host.HasPassword);
                await host.RecoverOwner(second, Password);
                Assert.True(host.HasPassword);
                Assert.True(host.AsksAtStart);
                Assert.Null(StoreLocks.OpenSaved(data));
                Assert.Equal(settings.Address + "/ui/", await host.PageLink());
                Assert.True(await host.IsOwner(Password));
                await Assert.ThrowsAsync<ArgumentException>(() => host.SetPhrase(null, first));
                await Assert.ThrowsAsync<WrongPhraseException>(() => host.RecoverOwner(first, null));
                Assert.True(await host.IsOwner(Password));
                await host.RecoverOwner(second, null);
                Assert.False(await host.IsOwner(Password));
                Assert.NotNull(await Follow(settings, await host.PageLink()));

                // changed on the page itself: said, not shown as a login that fails
                using (var page = await Follow(settings, await host.PageLink()))
                    await page!.Post(Setup.OwnerPath, new { password = "changed-on-the-page" });
                await Assert.ThrowsAsync<OtherPasswordException>(host.PageLink);
                await host.RecoverOwner(second, null);
                Assert.NotNull(await Follow(settings, await host.PageLink()));
            }
            Assert.Throws<WrongPasswordException>(() => StoreLocks.Load(data).OpenWithPassword(Password));

            // the setting of one day: the start does not ask, but the owner has a password
            var open = StoreLocks.OpenSaved(data)!;
            data.SaveSecret("open", Convert.ToBase64String(open.Key!));
            Assert.Equal(open.Key, StoreLocks.OpenSaved(data)!.Key);
            await using (var host = new KeyKnockHost(data, settings, open)) Assert.Equal((true, false), (host.HasPassword, host.AsksAtStart));
            // a key of another store opens nothing: the password is asked
            data.SaveSecret("open", Convert.ToBase64String(key.Key!));
            Assert.Null(StoreLocks.OpenSaved(data));

            // another computer: the file and the phrase, no password there either
            var other = new DataFolder(Path.Combine(root, "other"));
            await Setup.Restore(other, null, Assert.Single(Directory.GetFiles(target)), second, null);
            await using (var host = new KeyKnockHost(other, other.LoadSettings(), StoreLocks.OpenSaved(other)!))
            {
                await host.Start();
                using var page = await Follow(settings, await host.PageLink());
                Assert.Equal("fake-gitlab-token", await WithRealOpenBao.Read(page!, "acme/gitlab"));
            }
        }
        finally { await WithRealOpenBao.Delete(root); }
    }
}

/// <summary>In a class of its own to run in parallel.</summary>
public class PhraseWithRealOpenBao
{
    const string OldPassword = "old-pass-1", NewPassword = "k7m2xq", LastPassword = "x9f4wd";

    static async Task<bool> Opens(Settings settings, string password)
    {
        using var login = new BaoClient(settings.Address);
        try { await login.Login(Setup.OwnerUser, password); } catch (BaoException x) when (x.Status == 400) { return false; }
        var self = await login.Get("auth/token/lookup-self");
        Assert.InRange((int?)self?["data"]?["ttl"] ?? 0, 1, 3600);
        return await WithRealOpenBao.Read(login, "acme/gitlab") == "fake-gitlab-token";
    }

    [BaoFact]
    public async Task The_phrase_and_the_password_open_the_store()
    {
        var port = Setup.FreePort();
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 5 };
        var data = new DataFolder(Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N")));
        string first = Phrase.New(), second = Phrase.New();
        try
        {
            await Assert.ThrowsAsync<ArgumentException>(() => Setup.Run(data, settings, "short", first));
            Assert.False(Directory.Exists(data.Root));
            var key = await Setup.Run(data, settings, OldPassword, first);

            // a store as an older KeyKnock left it: the seal key lies there for the Windows account alone, there is no phrase
            data.SaveSecret("seal", key.Seal);
            data.DeleteSecret("lock");
            await using (var host = new KeyKnockHost(data, settings))
            {
                await host.Start();
                using var owner = new BaoClient(settings.Address);
                await owner.Login(Setup.OwnerUser, OldPassword);
                await WithRealOpenBao.WriteWhenReady(owner, "acme/gitlab", "fake-gitlab-token");
                await owner.Must(HttpMethod.Delete, "auth/userpass/users/" + Setup.PhraseUser);
                Assert.False(host.HasPhrase);
                Assert.False(host.NeedsUpdate); // it works as before
                await Assert.ThrowsAsync<InvalidOperationException>(() => host.SwitchOnBackups(Path.GetTempPath()));
                await Assert.ThrowsAsync<InvalidOperationException>(() => host.RecoverOwner(first, NewPassword));

                // the update: from now on no file on the disk opens the store by itself
                Assert.False(await host.IsOwner("wrong-password"));
                Assert.True(await host.IsOwner(OldPassword));
                await Assert.ThrowsAsync<BaoException>(() => host.SetPhrase("wrong-password", second));
                Assert.True(data.HasSecret("seal"));
                await host.SetPhrase(OldPassword, second);
                Assert.True(host.HasPhrase);
                Assert.False(data.HasSecret("seal"));
                Assert.DoesNotContain(data.Secrets(), n => data.LoadSecret(n).Contains(key.Seal));

                // a wrong phrase and a short password change nothing
                await Assert.ThrowsAsync<WrongPhraseException>(() => host.RecoverOwner(first, NewPassword));
                Assert.Equal((AccessKind.LoginFailed, KeyKnockHost.RecoveryPhrase), (host.History.Last(1)[0].Kind, host.History.Last(1)[0].Who));
                await Assert.ThrowsAsync<ArgumentException>(() => host.RecoverOwner(second, "short"));
                Assert.True(await Opens(settings, OldPassword));

                // while KeyKnock runs
                await host.RecoverOwner(second.ToUpperInvariant() + " ", NewPassword);
                Assert.True(await Opens(settings, NewPassword));
                Assert.False(await Opens(settings, OldPassword));
                Assert.Single(host.History.Last(100_000), e => (e.Kind, e.Who, e.Secret) == (AccessKind.Admin, KeyKnockHost.RecoveryPhrase, Setup.OwnerPath));

                // the account of the phrase is of no use outside KeyKnock's own recovery, and not even the owner makes a root token
                using var thief = new BaoClient(settings.Address);
                await thief.Login(Setup.PhraseUser, Phrase.Open(StoreLocks.Load(data).Phrase, second).Account);
                Assert.Equal(500, (await thief.Send(HttpMethod.Post, Setup.OwnerPath, new { password = "fake-thief-pass" })).Status);
                Assert.Equal("403", await WithRealOpenBao.Read(thief, "acme/gitlab"));
                Assert.Equal(405, (await thief.Send(HttpMethod.Get, "sys/generate-root/attempt")).Status);
                Assert.True(await Opens(settings, NewPassword));
            }

            // after a restart: locked, and only the present password opens it
            Assert.Throws<InvalidOperationException>(() => new KeyKnockHost(data, settings));
            var locks = StoreLocks.Load(data);
            Assert.Throws<WrongPasswordException>(() => locks.OpenWithPassword(OldPassword));
            Assert.Equal(key.Seal, locks.OpenWithPassword(NewPassword).Seal);

            // forgotten while it is locked
            await Assert.ThrowsAsync<WrongPhraseException>(() => KeyKnockHost.RecoverLocked(data, settings, first, LastPassword));
            await KeyKnockHost.RecoverLocked(data, settings, second, LastPassword);
            Assert.Throws<WrongPasswordException>(() => StoreLocks.Load(data).OpenWithPassword(NewPassword));
            await using (var host = new KeyKnockHost(data, settings, StoreLocks.Load(data).OpenWithPassword(LastPassword)))
            {
                await host.Start();
                Assert.True(await Opens(settings, LastPassword));
                Assert.False(await Opens(settings, NewPassword));

                // changed on the page: the start stops asking, the password stays until the phrase removes it
                Assert.False(await host.DropPassword("not-the-password"));
                Assert.Equal((true, false), (host.HasPassword, host.AsksAtStart));
                Assert.True(await Opens(settings, LastPassword));

                // typed for the last time: it opens nothing any more, and the store opens by itself
                // and a store of an older KeyKnock can keep permissions from then on, without a restart
                using (var owner = new BaoClient(settings.Address))
                {
                    await owner.Login(Setup.OwnerUser, LastPassword);
                    await owner.Must(HttpMethod.Put, "sys/policies/acl/keyknock-tray", new { policy = $$"""
                        path "{{Setup.RulesPath}}" { capabilities = ["create", "read", "update"] }
                        path "secrets/data/*" { capabilities = ["create", "update", "patch"] }
                        """ });
                }
                Assert.False(await host.Tray(Setup.MayRemember));
                Assert.True(await host.DropPassword(LastPassword));
                Assert.True(await host.Tray(Setup.MayRemember));
                Assert.Equal((false, false), (host.HasPassword, host.AsksAtStart));
                Assert.False(await Opens(settings, LastPassword));
                Assert.Contains("wrapped_token=", await host.PageLink());
            }
            Assert.Throws<WrongPasswordException>(() => StoreLocks.Load(data).OpenWithPassword(LastPassword));
            Assert.Equal(key.Seal, StoreLocks.Load(data).OpenWithPhrase(second).Seal);
            await using (var host = new KeyKnockHost(data, settings, StoreLocks.OpenSaved(data)!))
            {
                await host.Start();
                Assert.Contains("wrapped_token=", await host.PageLink());
            }

            // nothing secret in any file KeyKnock or OpenBao writes as text
            foreach (var file in new[] { data.HistoryFile, data.LogFile, data.AppLogFile, data.BaoConfig }.Where(File.Exists))
            {
                var text = await File.ReadAllTextAsync(file);
                foreach (var secret in new[] { first, second, OldPassword, NewPassword, LastPassword, key.Seal }) Assert.False(text.Contains(secret), "a secret is in " + Path.GetFileName(file));
            }
        }
        finally { await WithRealOpenBao.Delete(data.Root); }
    }
}
