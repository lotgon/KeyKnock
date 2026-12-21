using System.Collections.Concurrent;
using System.Text;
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

/// <summary>Runs against a real OpenBao when bao.exe can be found (KEYKNOCK_BAO, PATH, or next to the tests).</summary>
sealed class BaoFactAttribute : FactAttribute
{
    public BaoFactAttribute()
    {
        try { Setup.FindBao(null); } catch (FileNotFoundException) { Skip = "bao.exe not found: set KEYKNOCK_BAO"; }
    }
}

public class WithRealOpenBao
{
    const string OwnerPassword = "owner-password-for-the-test";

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
            Assert.NotEmpty(await Setup.Run(data, settings, OwnerPassword));
            await using var host = new KeyKnockHost(data, settings);
            var answers = new ConcurrentQueue<Answer>();
            var problems = new ConcurrentQueue<string>();
            var asked = 0;
            host.Ask = _ => { asked++; return Task.FromResult(answers.TryDequeue(out var a) ? a : Answer.NoAnswer); };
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

            // which records ask is a record in OpenBao that only the owner may write; every change is recorded and shown
            Assert.Empty(host.AskRules);
            // the owner password once: it starts an owner session of one hour, OpenBao ends the token itself
            // (as in a store made before owner sessions, where an owner login lived a month)
            await owner.Post($"auth/userpass/users/{Setup.OwnerUser}", new { token_ttl = 0, token_max_ttl = 0 });
            Environment.SetEnvironmentVariable("KEYKNOCK_OWNER_PASSWORD", OwnerPassword);
            Assert.Equal(0, (await Kk("ask", "add", "acme/jira-admin")).Code);
            Environment.SetEnvironmentVariable("KEYKNOCK_OWNER_PASSWORD", null);
            var until = OwnerSession.Until(data);
            Assert.NotNull(until);
            Assert.InRange(until!.Value, DateTimeOffset.Now.AddMinutes(55), DateTimeOffset.Now.AddMinutes(61));
            Assert.Equal(0, (await Kk("ask", "add", "*/prod-*")).Code);
            Assert.Equal(0, (await Kk("ask", "add", "acme/to-be-removed")).Code);
            // kk logout revokes it: the next change wants the password again (here no console to type it)
            Assert.Equal(0, (await Kk("logout")).Code);
            Assert.Null(OwnerSession.Until(data));
            Assert.Equal(2, (await Kk("ask", "remove", "acme/to-be-removed")).Code);
            Environment.SetEnvironmentVariable("KEYKNOCK_OWNER_PASSWORD", OwnerPassword);
            Assert.Equal(0, (await Kk("ask", "remove", "acme/to-be-removed")).Code);
            Environment.SetEnvironmentVariable("KEYKNOCK_OWNER_PASSWORD", null);
            // a revoked token in the file does not count: OpenBao is asked, not the file
            var kept = new BaoClient(settings.Address);
            Assert.True(await OwnerSession.Resume(data, kept));
            await kept.Send(HttpMethod.Post, "auth/token/revoke-self");
            Assert.False(await OwnerSession.Resume(data, new BaoClient(settings.Address)));
            Assert.Null(OwnerSession.Until(data));
            Assert.Equal(["acme/jira-admin", "*/prod-*"], await host.ReloadAsk());
            var changes = host.History.Last(30);
            Assert.Contains(changes, e => (e.Kind, e.Who, e.Secret, e.Why) == (AccessKind.Write, Setup.OwnerUser, "keyknock/ask", "kk ask add */prod-*"));
            Assert.Contains(changes, e => (e.Kind, e.Who, e.Secret) == (AccessKind.Admin, "ask rules", "removed acme/to-be-removed"));
            Assert.Contains("acme/jira-admin", (await Kk("ask")).Output);

            // two project files that use the same record, with a plain value and comments
            Directory.CreateDirectory(projects);
            var a = Path.Combine(projects, "a.env");
            var b = Path.Combine(projects, "b.env");
            var c = Path.Combine(projects, "c.env");
            File.WriteAllText(a, "# Jira, read-only: reports\nJIRA_URL=kk:acme/jira-viewer#url\nJIRA_TOKEN=kk:acme/jira-viewer#password\nDAYS=7\n");
            File.WriteAllText(b, "TOKEN=kk:acme/jira-viewer#password\nGITLAB_TOKEN=kk:acme/gitlab\n# cleanup script only\nADMIN=kk:acme/jira-admin#password\n");
            File.WriteAllText(c, "CONFLUENCE=kk:acme/confluence#password\nJIRA_USER=kk:acme/jira-viewer#user\n");

            // the default account may see the rules, not change them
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
            Assert.Contains("set up, asks the owner", vars.Output);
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
            host.ForgetGrants();
            answers.Enqueue(Answer.CompanyForAnHour);
            Assert.Equal("fake-prod-pass", await Read(account, "acme/prod-db#password"));
            Assert.Equal("fake-admin-pass", await Read(account, "acme/jira-admin#password"));
            Assert.Equal(6, asked);
            host.ForgetGrants();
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
            await Setup.WriteSecret(owner, SecretRef.Parse("other/after-refusals"), "fake-after");
            Assert.Equal("fake-after", await Read(owner, "other/after-refusals"));
            Assert.Equal(200, await owner.Health());
            Assert.Empty(problems);
            Assert.DoesNotContain("fake-", File.ReadAllText(data.HistoryFile));
        }
        finally
        {
            Environment.SetEnvironmentVariable("KEYKNOCK_DATA", oldData);
            foreach (var folder in new[] { data.Root, projects })
                for (var i = 0; i < 20 && Directory.Exists(folder); i++)
                    try { Directory.Delete(folder, true); } catch (IOException) { await Task.Delay(200); } catch (UnauthorizedAccessException) { await Task.Delay(200); }
        }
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
    static async Task WriteWhenReady(BaoClient owner, string secret, string value)
    {
        for (var i = 0; ; i++)
            try { await Setup.WriteSecret(owner, SecretRef.Parse(secret), value); return; }
            catch (BaoException) when (i < 50) { await Task.Delay(200); }
    }

    /// <summary>The value of the field, or the HTTP status when nothing was given.</summary>
    static async Task<string> Read(BaoClient client, string secret)
    {
        var s = SecretRef.Parse(secret);
        var (status, body) = await client.Send(HttpMethod.Get, s.DataPath);
        Assert.True(status != 200 || body?["wrap_info"] == null);
        return status == 200 ? (string?)body?["data"]?["data"]?[s.Field] ?? "no value" : status.ToString();
    }
}
