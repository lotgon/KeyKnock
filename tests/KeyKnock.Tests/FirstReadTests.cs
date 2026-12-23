using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xunit;

namespace KeyKnock.Tests;

public class CallerTests
{
    static string Dotnet => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");

    [Fact]
    public void A_signed_program_is_known_by_its_signer_and_a_changed_file_by_its_path()
    {
        Assert.StartsWith("dotnet.exe (signed by ", CallerProgram.Identity(Dotnet));
        var copy = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N") + ".exe");
        try
        {
            var bytes = File.ReadAllBytes(Dotnet);
            bytes[bytes.Length / 3] ^= 1;
            File.WriteAllBytes(copy, bytes);
            Assert.Equal(copy, CallerProgram.Identity(copy));
        }
        finally { File.Delete(copy); }
    }

    [Theory]
    [InlineData("kk", @"C:\tools\KeyKnock\kk.exe", true)]
    [InlineData("bash", @"C:\Program Files\Git\usr\bin\bash.exe", true)]
    [InlineData("sort", @"C:\Program Files\Git\usr\bin\sort.exe", true)]
    [InlineData("NODE", @"D:\x\NODE.exe", true)]
    [InlineData("python3.12", @"D:\x\python3.12.exe", true)]
    [InlineData("WindowsTerminal", @"C:\Program Files\WindowsApps\x\WindowsTerminal.exe", true)]
    [InlineData("Code", @"C:\x\Code.exe", true)]
    [InlineData("nodepad", @"C:\x\nodepad.exe", false)]
    [InlineData("claude", @"C:\Users\x\claude.exe", false)]
    [InlineData("git-remote-https", @"D:\PortableGit\mingw64\libexec\git-core\git-remote-https.exe", true)]
    [InlineData("git-bash", @"C:\Program Files\Git\git-bash.exe", true)]
    [InlineData("x", @"C:\Users\x\scoop\apps\git\2.50.0\usr\bin\x.exe", true)]
    [InlineData("where", @"C:\Windows\System32\where.exe", true)]
    [InlineData("tool", @"D:\git\project\bin\tool.exe", false)]
    [InlineData("tool", @"D:\git\project\usr\tool.exe", false)]
    [InlineData("tool", @"C:\Windows\Temp\tool.exe", false)]
    [InlineData("tool", @"C:\WindowsX\tool.exe", false)]
    public void Shells_and_interpreters_only_pass_it_on(string name, string path, bool goBetween) => Assert.Equal(goBetween, CallerProgram.IsGoBetween(name, path));

    [Fact]
    public async Task The_owner_of_a_connection_is_found_and_a_stranger_is_unknown()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server);
        var end = (IPEndPoint)client.Client.LocalEndPoint!;
        Assert.StartsWith(Process.GetCurrentProcess().ProcessName, CallerProgram.Find(end, server).Chain);
        Assert.Equal(Caller.Unknown, CallerProgram.Find(end, server + 1));
        Assert.Equal(Caller.Unknown, CallerProgram.Find(null, server));
        // the same number at another address is another connection
        Assert.Equal(Caller.Unknown, CallerProgram.Find(new(IPAddress.Parse("127.0.0.2"), end.Port), server));
        Assert.True(CallerProgram.Listens(Environment.ProcessId, server));
        Assert.False(CallerProgram.Listens(Environment.ProcessId, end.Port));
        Assert.False(CallerProgram.Listens(Environment.ProcessId + 1, server));
        // others at the same port of other addresses do not get what is sent to 127.0.0.1
        using var second = new TcpListener(IPAddress.Parse("127.0.0.2"), server);
        using var all = new TcpListener(IPAddress.Any, server);
        second.Start();
        all.Start();
        Assert.True(CallerProgram.Listens(Environment.ProcessId, server));
        using var elsewhere = new TcpListener(IPAddress.Any, 0);
        elsewhere.Start();
        Assert.False(CallerProgram.Listens(Environment.ProcessId, ((IPEndPoint)elsewhere.LocalEndpoint).Port));
    }

    [Fact]
    public void The_setup_does_not_take_over_the_access_rights_of_an_empty_folder()
    {
        var folder = new DataFolder(Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N")));
        Directory.CreateDirectory(folder.Root);
        try
        {
            folder.Create();
            Assert.True(new DirectoryInfo(folder.Root).GetAccessControl().AreAccessRulesProtected);
            File.WriteAllText(Path.Combine(folder.Root, "a.txt"), "x");
            folder.Create();
            Assert.True(File.Exists(Path.Combine(folder.Root, "a.txt")));

            // the owner may keep the store on another drive
            var target = Directory.CreateDirectory(Path.Combine(folder.Root, "target")).FullName;
            var link = new DataFolder(Path.Combine(folder.Root, "link"));
            Process.Start("cmd", ["/c", "mklink", "/J", link.Root, target]).WaitForExit();
            link.Create();
            Assert.Equal(target, new DirectoryInfo(link.Root).LinkTarget);
            Directory.Delete(link.Root);
        }
        finally { Directory.Delete(folder.Root, true); }
    }

    [Fact]
    public void A_permission_holds_for_one_program_one_account_and_one_record()
    {
        var p = new Permission("default", @"C:\x\one.exe", "acme/jira", DateTimeOffset.Now);
        var e = new AccessEvent(DateTimeOffset.Now, AccessKind.Ask, "default", "acme/jira") { App = @"c:\X\One.exe" };
        Assert.True(p.Covers(e));
        Assert.False(p.Covers(e with { App = @"C:\y\one.exe" }));
        Assert.False(p.Covers(e with { App = "" }));
        Assert.False((p with { App = "" }).Covers(e with { App = "" }));
        Assert.False(p.Covers(e with { Who = "agent" }));
        Assert.False(p.Covers(e with { Secret = "acme/jira-admin" }));
        Assert.False((p with { Until = DateTimeOffset.Now.AddSeconds(-1) }).Covers(e));
        // a pattern works for an hour, never for always
        Assert.True((p with { Record = "acme/*", Until = DateTimeOffset.Now.AddMinutes(1) }).Covers(e));
        Assert.False((p with { Record = "acme/*" }).Covers(e));
        Assert.False((p with { Record = "*" }).Covers(e));
        Assert.Equal(("acme/*", "alone"), (KeyKnockHost.Company("acme/jira"), KeyKnockHost.Company("alone")));
    }
}

/// <summary>While KeyKnock's OpenBao is down, another program takes its port, says yes to everything and keeps what it was sent.</summary>
public class ImpostorWithRealOpenBao
{
    [BaoFact]
    public async Task A_password_goes_only_to_the_own_OpenBao_and_wrong_ones_lock_nobody_out()
    {
        var root = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N"));
        var port = Setup.FreePort();
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 5 };
        var data = new DataFolder(root);
        try
        {
            await Setup.Run(data, settings, null, Phrase.New());
            await using (var host = new KeyKnockHost(data, settings, StoreLocks.OpenSaved(data)!))
            {
                await host.Start();
                using var client = new BaoClient(settings.Address);
                for (var i = 0; i < 7; i++) await Assert.ThrowsAsync<BaoException>(() => client.Login(Setup.DefaultClient, "fake-wrong"));
                await client.Login(Setup.DefaultClient, data.LoadSecret("client-default"));
            }

            var heard = new StringBuilder();
            using var impostor = new TcpListener(IPAddress.Loopback, port);
            impostor.Start();
            var answering = Task.Run(async () =>
            {
                var buffer = new byte[65536];
                while (true)
                {
                    using var connection = await impostor.AcceptTcpClientAsync();
                    var stream = connection.GetStream();
                    try
                    {
                        for (var end = new CancellationTokenSource(200); ;)
                        {
                            var count = await stream.ReadAsync(buffer, end.Token);
                            if (count == 0) break;
                            lock (heard) heard.Append(Encoding.UTF8.GetString(buffer, 0, count));
                        }
                    }
                    catch (OperationCanceledException) { }
                    try { await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"u8.ToArray()); } catch (IOException) { }
                }
            });
            await using (var host = new KeyKnockHost(data, settings, StoreLocks.OpenSaved(data)!))
            {
                Assert.Contains("another program", (await Assert.ThrowsAsync<HttpRequestException>(() => host.Start())).Message);
                await Assert.ThrowsAsync<HttpRequestException>(host.PageLink);
                await Assert.ThrowsAsync<HttpRequestException>(() => host.Tray(Setup.MayChange));
            }
            impostor.Stop();
            lock (heard)
            {
                Assert.Contains("sys/health", heard.ToString());
                Assert.DoesNotContain("password", heard.ToString());
            }
        }
        finally { await WithRealOpenBao.Delete(root); }
    }
}

/// <summary>Two programs, that is two copies of curl under other names, read the same store.</summary>
public class FirstReadWithRealOpenBao
{
    [BaoFact]
    public async Task The_first_read_asks_and_the_answer_is_remembered()
    {
        var root = Path.Combine(Path.GetTempPath(), "keyknock-test-" + Guid.NewGuid().ToString("N"));
        var port = Setup.FreePort();
        var settings = new Settings { Port = port, HookPort = port + 2, AnswerSeconds = 5 };
        var data = new DataFolder(Path.Combine(root, "store"));
        string Copy(string folder, string name)
        {
            var file = Path.Combine(Directory.CreateDirectory(Path.Combine(root, folder)).FullName, name);
            // a byte more: the signature does not fit any more, so the path tells the copies apart
            File.WriteAllBytes(file, [.. File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "curl.exe")), 0]);
            return file;
        }
        try
        {
            string one = Copy("a", "agentone.exe"), two = Copy("a", "agenttwo.exe"), namesake = Copy("b", "agentone.exe");
            await Setup.Run(data, settings, null, Phrase.New());
            string token = "";
            async Task<string> Get(string exe, string record, bool shell = false)
            {
                string[] args = ["-s", "-o", "NUL", "-w", "%{http_code}", "-H", "X-Vault-Token: " + token, "-H", "X-KeyKnock-Program: Codex", $"{settings.Address}/v1/secrets/data/{record}"];
                var start = shell ? new ProcessStartInfo("cmd", ["/c", exe, .. args]) : new ProcessStartInfo(exe, args);
                start.RedirectStandardOutput = true;
                using var p = Process.Start(start)!;
                var text = await p.StandardOutput.ReadToEndAsync();
                await p.WaitForExitAsync();
                return text;
            }

            var questions = new ConcurrentQueue<ReadQuestion>();
            var answer = Answer.Deny;
            Task<Answer> Ask(ReadQuestion q) { questions.Enqueue(q); return Task.FromResult(answer); }
            ReadQuestion Question() { Assert.True(questions.TryDequeue(out var q)); Assert.Empty(questions); return q!; }

            await using (var host = new KeyKnockHost(data, settings, StoreLocks.OpenSaved(data)!))
            {
                host.Ask = Ask;
                await host.Start();
                using var owner = (await NoPasswordWithRealOpenBao.Follow(settings, await host.PageLink()))!;
                foreach (var record in new[] { "acme/jira", "acme/gitlab", "acme/mail" }) await WithRealOpenBao.WriteWhenReady(owner, record, "fake-" + record);
                using var client = new BaoClient(settings.Address);
                await client.Login(Setup.DefaultClient, data.LoadSecret("client-default"));
                token = client.Token!;

                // no: nothing is given. The name it gives itself is only what it says; question, answer and read share an id
                Assert.Equal("500", await Get(one, "acme/jira"));
                var q = Question();
                Assert.Equal((one, "Codex", false, true), (q.Event.App, q.Event.Program, q.EveryTime, q.MayRemember));
                Assert.StartsWith("agentone < ", q.Event.Chain);
                Assert.Equal(["acme/jira"], q.Records);
                Assert.Equal([AccessKind.Denied, AccessKind.Ask], host.History.Last(2).Select(e => e.Kind));
                answer = Answer.Once;
                Assert.Equal("200", await Get(one, "acme/jira"));
                Assert.Equal(q.Event.App, Question().Event.App);
                var lines = host.History.Last(3);
                Assert.Equal([AccessKind.Read, AccessKind.Allowed, AccessKind.Ask], lines.Select(e => e.Kind));
                Assert.NotNull(lines[0].RequestId);
                Assert.All(lines, e => Assert.Equal((lines[0].RequestId, one, "Codex"), (e.RequestId, e.App, e.Program)));

                // once is once; always is always, for this program and this record
                answer = Answer.Always;
                Assert.Equal("200", await Get(one, "acme/jira"));
                Question();
                Assert.True(host.History.Last(2)[1].Always);
                answer = Answer.Deny;
                Assert.Equal("200", await Get(one, "acme/jira"));
                Assert.Equal("200", await Get(one, "acme/jira", shell: true));
                Assert.StartsWith("agentone < cmd < ", host.History.Last(1)[0].Chain);
                Assert.Empty(questions);
                foreach (var (exe, record) in new[] { (two, "acme/jira"), (namesake, "acme/jira"), (one, "acme/gitlab") })
                {
                    Assert.Equal("500", await Get(exe, record));
                    Assert.Equal((exe, record), (questions.Single().Event.App, Question().Records.Single()));
                }

                // a name that would be a pattern is refused, and nobody is asked
                answer = Answer.Always;
                foreach (var pattern in new[] { "acme/*", "*", "acme/j*" }) Assert.Equal("500", await Get(one, pattern));
                Assert.Empty(questions);
                Assert.Single(host.Permissions);

                // an hour: for this program too, and not kept
                answer = Answer.SecretForAnHour;
                Assert.Equal("200", await Get(two, "acme/gitlab"));
                Question();
                answer = Answer.Deny;
                Assert.Equal("200", await Get(two, "acme/gitlab"));
                Assert.Empty(questions);
                Assert.Equal("500", await Get(one, "acme/gitlab"));
                Question();
                answer = Answer.Always;
                Assert.Equal("200", await Get(one, "acme/gitlab"));
                Question();

                // an ask rule is stronger, and there is no "always" for it
                await Setup.WriteAskRules(owner, ["acme/jira"]);
                Assert.Equal("200", await Get(one, "acme/jira"));
                Assert.Equal("200", await Get(one, "acme/jira"));
                Assert.Equal([true, true], questions.Select(x => x.EveryTime));
                questions.Clear();
                await Setup.WriteAskRules(owner, []);
                answer = Answer.Deny;
                Assert.Equal("200", await Get(one, "acme/jira"));
                Assert.Empty(questions);
                Assert.Equal(3, host.Permissions.Count);

                // no program may read or write the permissions
                using var tray = new BaoClient(settings.Address);
                await tray.Login(AccessEvent.TrayUser, data.LoadSecret("tray"));
                Assert.Equal(403, (await client.Send(HttpMethod.Get, Setup.PermissionsPath)).Status);
                Assert.Equal(403, (await client.Send(HttpMethod.Post, Setup.PermissionsPath, new { data = new { } })).Status);
                Assert.Equal(500, (await tray.Send(HttpMethod.Post, Setup.PermissionsPath, new { data = new { } })).Status);
            }

            // after a restart the lasting ones are there, the hour is over
            questions.Clear();
            await using (var host = new KeyKnockHost(data, settings, StoreLocks.OpenSaved(data)!))
            {
                host.Ask = Ask;
                await host.Start();
                Assert.Equal([(one, "acme/gitlab"), (one, "acme/jira")], host.Permissions.Select(p => (p.App, p.Record)));
                Assert.Equal("200", await Get(one, "acme/jira"));
                Assert.Empty(questions);

                // one is taken back: the next read of the same login asks, the other permission stays
                await host.TakeBack(host.Permissions[1]);
                Assert.Equal((AccessKind.TakenBack, "acme/jira", one), (host.History.Last(1)[0].Kind, host.History.Last(1)[0].Secret, host.History.Last(1)[0].App));
                Assert.Equal("500", await Get(one, "acme/jira"));
                Question();
                Assert.Equal("200", await Get(one, "acme/gitlab"));
                Assert.Empty(questions);

                // the owner removes the rest on the OpenBao page: it holds for the very next read
                using var owner = (await NoPasswordWithRealOpenBao.Follow(settings, await host.PageLink()))!;
                await Setup.WritePermissions(owner, []);
                Assert.Equal("500", await Get(one, "acme/gitlab"));
                Question();

                // the same program asks twice: the answer to one question closes the other
                var waiting = new ConcurrentQueue<(ReadQuestion Question, TaskCompletionSource<Answer> Answer)>();
                host.Ask = x => { var t = new TaskCompletionSource<Answer>(); waiting.Enqueue((x, t)); return t.Task; };
                var both = new[] { Get(one, "acme/mail"), Get(one, "acme/mail") };
                for (var i = 0; waiting.Count < 2 && i < 40; i++) await Task.Delay(100);
                Assert.Equal(2, waiting.Count);
                waiting.TryDequeue(out var answered);
                answered.Answer.SetResult(Answer.Always);
                Assert.Equal(["200", "200"], await Task.WhenAll(both));
                Assert.True(waiting.Single().Question.Settled.IsCancellationRequested);
                Assert.Equal("acme/mail", Assert.Single(host.Permissions).Record);
                host.Ask = Ask;

                // several records of one process: one question
                using var client = new BaoClient(settings.Address);
                await client.Login(Setup.DefaultClient, data.LoadSecret("client-default"));
                answer = Answer.Once;
                Assert.Equal(["fake-acme/gitlab", "fake-acme/jira"], await Task.WhenAll(WithRealOpenBao.Read(client, "acme/gitlab"), WithRealOpenBao.Read(client, "acme/jira")));
                Assert.Equal(["acme/gitlab", "acme/jira"], Question().Records);
                // also when they come one after the other
                var slow = new List<Task<string>>();
                foreach (var record in new[] { "acme/gitlab", "acme/jira", "acme/none" }) { slow.Add(WithRealOpenBao.Read(client, record)); await Task.Delay(200); }
                Assert.Equal(["fake-acme/gitlab", "fake-acme/jira", "404"], await Task.WhenAll(slow));
                Assert.Equal(["acme/gitlab", "acme/jira", "acme/none"], Question().Records);

                // a store of the KeyKnock before this one: its account may not keep permissions
                await owner.Must(HttpMethod.Put, "sys/policies/acl/keyknock-tray", new { policy = $$"""
                    path "{{Setup.RulesPath}}" { capabilities = ["create", "read", "update"] }
                    path "secrets/data/*" { capabilities = ["create", "update", "patch"] }
                    """ });
                Assert.False(await host.Tray(Setup.MayRemember));
                // nothing is saved, so the answer holds once and the owner is told
                var problems = new ConcurrentQueue<string>();
                host.Problem += problems.Enqueue;
                answer = Answer.Always;
                Assert.Equal("200", await Get(two, "acme/jira"));
                Assert.Contains("holds only once", Assert.Single(problems));
                // taken back while OpenBao does not take the new list: it holds at once, and does not come back with the old list
                await owner.Must(HttpMethod.Put, "sys/policies/acl/keyknock-tray", new { policy = $$"""
                    path "{{Setup.RulesPath}}" { capabilities = ["create", "read", "update"] }
                    path "{{Setup.PermissionsPath}}" { capabilities = ["read"] }
                    """ });
                await Assert.ThrowsAsync<BaoException>(() => host.TakeBack(Assert.Single(host.Permissions)));
                Assert.Empty(host.Permissions);
                await host.ReloadAsk();
                Assert.Empty(host.Permissions);
                Assert.Single(await Setup.ReadPermissions(owner));
                await owner.Must(HttpMethod.Put, "sys/policies/acl/keyknock-tray", new { policy = $$"""
                    path "{{Setup.RulesPath}}" { capabilities = ["create", "read", "update"] }
                    path "{{Setup.PermissionsPath}}" { capabilities = ["create", "read", "update"] }
                    """ });
                await host.ReloadAsk();
                Assert.Empty(await Setup.ReadPermissions(owner));
                await Setup.WritePermissions(owner, [new("default", one, "acme/mail", DateTimeOffset.Now)]);
                await owner.Must(HttpMethod.Put, "sys/policies/acl/keyknock-tray", new { policy = $$"""
                    path "{{Setup.RulesPath}}" { capabilities = ["create", "read", "update"] }
                    path "secrets/data/*" { capabilities = ["create", "update", "patch"] }
                    """ });
            }

            // the next start gives the account the right by itself
            questions.Clear();
            await using (var host = new KeyKnockHost(data, settings, StoreLocks.OpenSaved(data)!))
            {
                host.Ask = Ask;
                await host.Start();
                Assert.False(host.NeedsUpdate);
                Assert.Equal("200", await Get(two, "acme/jira"));
                Assert.True(Question().MayRemember);
                Assert.Equal(2, host.Permissions.Count);
            }
            Assert.DoesNotContain("fake-", File.ReadAllText(data.HistoryFile));
        }
        finally { await WithRealOpenBao.Delete(root); }
    }
}
