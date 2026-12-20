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
             "request":{"path":"{{path}}","operation":"{{operation}}","remote_port":0,"headers":{"x-keyknock-why":["check%20the%20list"],"x-keyknock-program":["tool.exe"]} },
             "response":{{response}} }
            """));

    [Fact]
    public void A_read_names_the_client_the_secret_and_the_reason()
    {
        var e = Parse("work/data/jira/api", "read", """{"data":{"data":{"value":"hmac-sha256:aa"},"metadata":{}}}""")!;
        Assert.Equal((AccessKind.Read, "proj", "work/jira/api", "tool.exe", "check the list"), (e.Kind, e.Who, e.Secret, e.Program, e.Why));
    }

    [Theory]
    [InlineData("work/data/a", "read", """{"wrap_info":{"accessor":"abc"}}""", "", AccessKind.Read)]
    [InlineData("work/data/a", "read", "{}", "1 error occurred: permission denied", AccessKind.Refused)]
    [InlineData("work/data/a", "read", "{}", "", AccessKind.NotFound)]
    [InlineData("work/data/a", "create", "{}", "", AccessKind.Write)]
    [InlineData("work/metadata/a", "delete", "{}", "", AccessKind.Delete)]
    [InlineData("work/metadata/", "list", "{}", "permission denied", AccessKind.Refused)]
    [InlineData("sys/policies/acl/x", "update", "{}", "", AccessKind.Admin)]
    [InlineData("auth/userpass/login/owner", "update", "{}", "invalid username or password", AccessKind.LoginFailed)]
    public void Kinds(string path, string operation, string response, string error, AccessKind kind) =>
        Assert.Equal(kind, Parse(path, operation, response, error)!.Kind);

    [Theory]
    [InlineData("work/metadata/", "list")]
    [InlineData("auth/userpass/login/proj", "update")]
    [InlineData("sys/wrapping/unwrap", "update")]
    [InlineData("sys/health", "read")]
    public void Nothing_to_show(string path, string operation) => Assert.Null(Parse(path, operation));

    [Fact]
    public void Own_requests_of_KeyKnock_are_not_shown() =>
        Assert.Null(Parse("sys/storage/raft/snapshot", "read", user: "userpass-keyknock"));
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
        Assert.Equal([new("A", "1"), new("B", "two words"), new("C", "x#y"), new("D", "plain"), new("E", "")], entries);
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
    public void A_secret_name_round_trips()
    {
        Assert.Equal("kk:work/jira/api", SecretRef.Parse("kk:work/jira/api").ToString());
        Assert.Equal(("work", "jira/api", "user"), (SecretRef.Parse("work/jira/api#user").Group, SecretRef.Parse("work/jira/api#user").Path, SecretRef.Parse("work/jira/api#user").Field));
        Assert.Throws<FormatException>(() => SecretRef.Parse("kk:nogroup"));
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

public class WithRealOpenBao
{
    [BaoFact]
    public async Task Reads_are_recorded_and_asked_about()
    {
        var port = 20000 + Random.Shared.Next(2000) * 10;
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 5 };
        var data = new DataFolder(Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N")));
        try
        {
            Assert.NotEmpty(await Setup.Run(data, settings, "owner-password-for-the-test"));
            await using var host = new KeyKnockHost(data, settings);
            var answers = new ConcurrentQueue<Answer>();
            var problems = new ConcurrentQueue<string>();
            var asked = 0;
            host.Ask = _ => { asked++; return Task.FromResult(answers.TryDequeue(out var a) ? a : Answer.NoAnswer); };
            host.Problem += problems.Enqueue;
            await host.Start();
            await host.Bao.WaitFor([200], TimeSpan.FromSeconds(30));

            using var owner = new BaoClient(settings.Address);
            await owner.Login(Setup.OwnerUser, "owner-password-for-the-test");
            await WriteWhenReady(owner, SecretRef.Parse("infrastructure/jira"), "fake-jira");
            await WriteWhenReady(owner, SecretRef.Parse("production/tt"), "fake-tt");
            await WriteWhenReady(owner, SecretRef.Parse("production/other"), "fake-other");
            await Setup.SetClient(owner, data, settings, "proj", ["infrastructure/jira", "production/*"]);
            await Setup.SetClient(owner, data, settings, "stranger", ["infrastructure/jira"]);
            Assert.Equal(["infrastructure/jira", "production/*"], Setup.Clients(data)["proj"]);

            using var client = new BaoClient(settings.Address) { Why = "café check", Program = "test" };
            await client.Login("proj", data.LoadSecret("client-proj"));
            using var stranger = new BaoClient(settings.Address);
            await stranger.Login("stranger", data.LoadSecret("client-stranger"));

            // an ordinary group: given at once, and recorded
            Assert.Equal("fake-jira", await Read(client, "infrastructure/data/jira"));
            var read = host.History.Last(1)[0];
            Assert.Equal((AccessKind.Read, "proj", "infrastructure/jira", "test", "café check"), (read.Kind, read.Who, read.Secret, read.Program, read.Why));

            // not in the client's list: refused by OpenBao, and the owner is not bothered
            Assert.Equal("403", await Read(client, "home/data/x"));
            Assert.Equal("403", await Read(stranger, "production/data/tt"));
            Assert.Equal((AccessKind.Refused, "stranger", 0), (host.History.Last(1)[0].Kind, host.History.Last(1)[0].Who, asked));

            // the owner logged in with the owner password and is not asked either
            Assert.Equal("fake-tt", await Read(owner, "production/data/tt"));
            Assert.Equal(0, asked);

            // a group that asks: nothing without the owner's yes
            Assert.Equal("500", await Read(client, "production/data/tt"));
            Assert.Equal([AccessKind.NoAnswer, AccessKind.Ask], host.History.Last(2).Select(e => e.Kind));
            answers.Enqueue(Answer.Deny);
            Assert.Equal("500", await Read(client, "production/data/tt"));
            Assert.Equal([AccessKind.Denied, AccessKind.Ask], host.History.Last(2).Select(e => e.Kind));
            answers.Enqueue(Answer.Once);
            Assert.Equal("fake-tt", await Read(client, "production/data/tt"));
            Assert.Equal([AccessKind.Read, AccessKind.Allowed, AccessKind.Ask], host.History.Last(3).Select(e => e.Kind));
            Assert.Equal(3, asked);

            // "this secret for an hour": the next read of it is not asked about, another secret still is
            answers.Enqueue(Answer.SecretForAnHour);
            Assert.Equal("fake-tt", await Read(client, "production/data/tt"));
            Assert.Equal("fake-tt", await Read(client, "production/data/tt"));
            Assert.Equal(4, asked);
            Assert.Equal([AccessKind.Read, AccessKind.AllowedByGrant], host.History.Last(2).Select(e => e.Kind));
            Assert.Equal("500", await Read(client, "production/data/other"));

            // "the whole group for an hour", for this client only
            answers.Enqueue(Answer.GroupForAnHour);
            Assert.Equal("fake-other", await Read(client, "production/data/other"));
            Assert.Equal("fake-tt", await Read(client, "production/data/tt"));
            Assert.Equal(6, asked);
            host.ForgetGrants();
            Assert.Equal("500", await Read(client, "production/data/other"));

            // OpenBao keeps working after refusals, and its log is still being read
            await owner.Post("sys/mounts/extra", new { type = "kv", options = new { version = "2" } });
            await owner.Must(HttpMethod.Delete, "sys/mounts/extra");
            Assert.Equal(200, await owner.Health());
            Assert.Empty(problems);
            Assert.DoesNotContain("fake-", File.ReadAllText(data.HistoryFile));
        }
        finally
        {
            for (var i = 0; i < 20 && Directory.Exists(data.Root); i++)
                try { Directory.Delete(data.Root, true); } catch (IOException) { await Task.Delay(200); } catch (UnauthorizedAccessException) { await Task.Delay(200); }
        }
    }

    // A new key-value group needs a moment before it takes writes.
    static async Task WriteWhenReady(BaoClient owner, SecretRef secret, string value)
    {
        for (var i = 0; ; i++)
            try { await Setup.WriteSecret(owner, secret, value); return; }
            catch (BaoException) when (i < 50) { await Task.Delay(200); }
    }

    /// <summary>The value, or the HTTP status when nothing was given.</summary>
    static async Task<string> Read(BaoClient client, string path)
    {
        var (status, body) = await client.Send(HttpMethod.Get, path);
        Assert.True(status != 200 || body?["wrap_info"] == null);
        return status == 200 ? (string?)body?["data"]?["data"]?["value"] ?? "no value" : status.ToString();
    }
}
