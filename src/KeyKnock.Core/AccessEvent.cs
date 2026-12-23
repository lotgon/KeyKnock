using System.Net;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace KeyKnock;

[JsonConverter(typeof(JsonStringEnumConverter<AccessKind>))]
public enum AccessKind { Read, NotFound, Ask, AskChange, Allowed, AllowedByGrant, Denied, NoAnswer, Refused, Write, Delete, LoginFailed, Admin, Backup, BackupFailed, TakenBack }

/// <summary>One line of the history. It never holds a secret value.</summary>
/// <param name="Program">What the program says it is, or what kk is going to start. Not checked, see <see cref="App"/>.</param>
public sealed partial record AccessEvent(DateTimeOffset Time, AccessKind Kind, string Who, string Secret, string Program = "", string Why = "", string Folder = "")
{
    /// <summary>The program that asks, as KeyKnock sees it: <see cref="Caller.App"/>. Empty: unknown.</summary>
    public string App { get; init; } = "";
    /// <summary>The processes it came through: <see cref="Caller.Chain"/>.</summary>
    public string Chain { get; init; } = "";
    /// <summary>See <see cref="Caller.GoBetween"/>.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool GoBetween { get; init; }

    /// <summary>OpenBao's id of the request: the same for a question, its answer and the read. For a change KeyKnock's own number.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? RequestId { get; init; }
    /// <summary>The client's end of the connection.</summary>
    [JsonIgnore] public IPEndPoint? Client { get; init; }
    /// <summary>The kv mount of a record: "secrets" for the owner's records, "keyknock" for KeyKnock's own.</summary>
    [JsonIgnore] public string Mount { get; init; } = "";

    /// <summary>For a request that is about to run: what it needs.</summary>
    [JsonIgnore] public Verdict Verdict { get; init; }
    [JsonIgnore] public string Path { get; init; } = "";
    /// <summary>The number KeyKnock gave to its own write.</summary>
    [JsonIgnore] public string Change { get; init; } = "";

    /// <summary>For a permission "for an hour": when it ends.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public DateTimeOffset? Until { get; init; }

    /// <summary>Allowed from now on, see <see cref="Permission"/>.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] public bool Always { get; init; }

    public AccessEvent By(Caller caller) => this with { App = caller.App, Chain = caller.Chain, GoBetween = caller.GoBetween };

    public const string TrayUser = "keyknock";

    /// <summary>Turns an OpenBao audit record into a history line, or null when there is nothing to show.</summary>
    public static AccessEvent? FromAudit(JsonNode? audit)
    {
        if ((string?)audit?["type"] != "response" || audit["request"] is not JsonNode request) return null;
        var path = (string?)request["path"] ?? "";
        var operation = (string?)request["operation"] ?? "";
        var failed = !string.IsNullOrEmpty((string?)audit["error"]);
        var who = Account((string?)audit["auth"]?["display_name"]);
        var wrap = audit["response"]?["wrap_info"];
        AccessKind kind;
        string secret;

        if (LoginPath().Match(path) is { Success: true } login)
        {
            if (!failed) return null;
            (kind, secret, who) = (AccessKind.LoginFailed, "", login.Groups[1].Value);
        }
        else if (SecretPath().Match(path) is { Success: true } m && !path.StartsWith("sys/") && !path.StartsWith("auth/") && !path.StartsWith("identity/"))
        {
            secret = Record(m);
            // Reading the ask rules is not news: they are no secret, and kk reads them on every run.
            // KeyKnock's own failed reads of them are in keyknock.log, not repeated in the history at every retry.
            if (m.Groups[1].Value == Setup.RulesMount && operation == "read" && (!failed || who == TrayUser)) return null;
            var values = m.Groups[2].Value == "data";
            if (operation is "list" or "help" || (!values && operation == "read")) { if (!failed) return null; kind = AccessKind.Refused; }
            else if (failed) kind = AccessKind.Refused;
            else if (wrap != null) kind = AccessKind.Read; // a wrapped answer hands the secret over too
            else if (operation == "read") kind = audit["response"]?["data"]?["data"] == null ? AccessKind.NotFound : AccessKind.Read;
            else kind = operation == "delete" || m.Groups[2].Value is "delete" or "destroy" ? AccessKind.Delete : AccessKind.Write;
        }
        else if (operation is "create" or "update" or "delete" or "patch" ? AdminPath().IsMatch(path) : path.StartsWith("sys/storage/raft/snapshot"))
        {
            if (who == TrayUser && operation == "read") return null;
            (kind, secret) = (failed ? AccessKind.Refused : AccessKind.Admin, path);
        }
        else return null;

        return new AccessEvent(DateTimeOffset.Now, kind, who.Length > 0 ? who : "?", secret, Header(request, BaoClient.ProgramHeader), Header(request, BaoClient.WhyHeader), Header(request, BaoClient.FolderHeader))
        {
            RequestId = (string?)request["id"],
            Client = ClientOf(request),
            Mount = path[..Math.Max(0, path.IndexOf('/'))],
            Path = path,
            Change = Header(request, BaoClient.ChangeHeader),
        };
    }

    static IPEndPoint? ClientOf(JsonNode request) =>
        IPAddress.TryParse((string?)request["remote_address"], out var address) && (int?)request["remote_port"] is > 0 and <= 65535 and var port
            ? new(address, port) : null;

    /// <summary>A request that is about to run: OpenBao's "request" record. Null for anything else, and for one OpenBao refuses by itself.</summary>
    public static AccessEvent? Upcoming(JsonNode? audit)
    {
        if ((string?)audit?["type"] != "request" || audit["request"] is not JsonNode request) return null;
        // No rights or a bad token: not worth a question.
        if (!string.IsNullOrEmpty((string?)audit["error"])) return null;
        var path = (string?)request["path"] ?? "";
        var account = (string?)audit["auth"]?["display_name"] ?? "";
        var who = Account(account);
        var record = path.StartsWith(SecretRef.Mount + "/") && SecretPath().Match(path) is { Success: true } m ? Record(m) : path;
        return new AccessEvent(DateTimeOffset.Now, AccessKind.Ask, who.Length > 0 ? who : "?", record, Header(request, BaoClient.ProgramHeader), Header(request, BaoClient.WhyHeader), Header(request, BaoClient.FolderHeader))
        {
            RequestId = (string?)request["id"],
            Client = ClientOf(request),
            Mount = path[..Math.Max(0, path.IndexOf('/'))],
            Path = path,
            Change = Header(request, BaoClient.ChangeHeader),
            Verdict = Gate.Judge(account, (string?)request["operation"] ?? "", path),
        };
    }

    // Records live in one mount, so its name is left out: "secrets/data/acme/jira" is "acme/jira".
    static string Record(Match m) => m.Groups[1].Value == SecretRef.Mount ? m.Groups[3].Value : m.Groups[1].Value + "/" + m.Groups[3].Value;

    static string Header(JsonNode request, string name)
    {
        var text = (string?)(request["headers"]?[name.ToLowerInvariant()] as JsonArray)?.FirstOrDefault() ?? "";
        return Clean(Uri.UnescapeDataString(text));
    }

    /// <summary>The account of a login: OpenBao's display name without the login method.</summary>
    public static string Account(string? displayName) => UserPrefix().Replace(displayName ?? "", "");

    /// <summary>A text a program gave, for one line of a window or the history.</summary>
    public static string Clean(string? text)
    {
        text = Spaces().Replace(text ?? "", " ").Trim();
        return text.Length > 300 ? text[..300] : text;
    }

    [GeneratedRegex(@"^userpass-")] private static partial Regex UserPrefix();
    [GeneratedRegex(@"^auth/[^/]+/login/(.+)$")] private static partial Regex LoginPath();
    [GeneratedRegex(@"^([^/]+)/(data|metadata|delete|undelete|destroy|subkeys)/(.*)$")] private static partial Regex SecretPath();
    [GeneratedRegex(@"^(sys/(policies|policy|mounts|auth|audit|config|seal|storage|generate-root|rekey|rotate)|auth/[^/]+/(users|create|role)|identity/)")] private static partial Regex AdminPath();
    [GeneratedRegex(@"[\s\p{C}]+")] private static partial Regex Spaces();
}
