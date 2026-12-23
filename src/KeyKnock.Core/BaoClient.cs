using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;

namespace KeyKnock;

public sealed class BaoException(int status, string message) : Exception(message)
{
    public int Status { get; } = status;
}

/// <summary>The few OpenBao API calls KeyKnock needs.</summary>
public sealed class BaoClient(string address) : IDisposable
{
    public const string WhyHeader = "X-KeyKnock-Why";
    public const string ProgramHeader = "X-KeyKnock-Program";
    public const string FolderHeader = "X-KeyKnock-Folder";
    /// <summary>Marks a write KeyKnock makes after the owner allowed it, see <see cref="KeyKnockHost"/>.</summary>
    public const string ChangeHeader = "X-KeyKnock-Change";

    // No proxy: the address is always this computer.
    readonly HttpClient _http = new(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri(address + "/v1/"), Timeout = TimeSpan.FromMinutes(5) };

    public string? Token { get; set; }
    public string? Why { get; set; }
    public string? Program { get; set; }
    /// <summary>The working folder of the program that asks: with one shared account it tells the projects apart.</summary>
    public string? Folder { get; set; }
    public string? Change { get; set; }

    public async Task<(int Status, JsonNode? Body)> Send(HttpMethod method, string path, object? body = null, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(method, path);
        if (Token != null) request.Headers.Add("X-Vault-Token", Token);
        // Header values must be ASCII, so the text travels percent-encoded.
        if (Why != null) request.Headers.Add(WhyHeader, Uri.EscapeDataString(Why));
        if (Program != null) request.Headers.Add(ProgramHeader, Uri.EscapeDataString(Program));
        if (Folder != null) request.Headers.Add(FolderHeader, Uri.EscapeDataString(Folder));
        if (Change != null) request.Headers.Add(ChangeHeader, Change);
        if (body != null) request.Content = JsonContent.Create(body, new MediaTypeHeaderValue(method == HttpMethod.Patch ? "application/merge-patch+json" : "application/json"));
        using var response = await _http.SendAsync(request, ct);
        var text = await response.Content.ReadAsStringAsync(ct);
        JsonNode? json = null;
        if (text.Length > 0) try { json = JsonNode.Parse(text); } catch (System.Text.Json.JsonException) { }
        return ((int)response.StatusCode, json);
    }

    /// <summary>Sends the request and throws unless it succeeded. The message never contains the sent values.</summary>
    public async Task<JsonNode?> Must(HttpMethod method, string path, object? body = null, CancellationToken ct = default)
    {
        var (status, json) = await Send(method, path, body, ct);
        if (status < 300) return json;
        var errors = json?["errors"] is JsonArray a ? string.Join("; ", a.Select(x => x?.ToString().Trim())) : "";
        throw new BaoException(status, $"{method} {path}: {status} {errors}");
    }

    public Task<JsonNode?> Get(string path, CancellationToken ct = default) => Must(HttpMethod.Get, path, null, ct);
    public Task<JsonNode?> Post(string path, object? body = null, CancellationToken ct = default) => Must(HttpMethod.Post, path, body ?? new { }, ct);

    /// <summary>A binary answer, such as a snapshot.</summary>
    public async Task<byte[]> Download(string path, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (Token != null) request.Headers.Add("X-Vault-Token", Token);
        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode) throw new BaoException((int)response.StatusCode, $"GET {path}: {(int)response.StatusCode}");
        return await response.Content.ReadAsByteArrayAsync(ct);
    }

    public async Task Upload(string path, byte[] body, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(body) };
        if (Token != null) request.Headers.Add("X-Vault-Token", Token);
        using var response = await _http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode) throw new BaoException((int)response.StatusCode, $"POST {path}: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync(ct)}");
    }

    public async Task Login(string user, string password, CancellationToken ct = default)
    {
        Token = null;
        var r = await Post($"auth/userpass/login/{Uri.EscapeDataString(user)}", new { password }, ct);
        Token = (string?)r?["auth"]?["client_token"] ?? throw new InvalidOperationException("OpenBao returned no token");
    }

    /// <summary>A login for somebody else: OpenBao keeps the token and gives it once, for this text.</summary>
    public async Task<string> LoginOnce(string user, string password, TimeSpan valid)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"auth/userpass/login/{Uri.EscapeDataString(user)}") { Content = JsonContent.Create(new { password }) };
        request.Headers.Add("X-Vault-Wrap-TTL", $"{(int)valid.TotalSeconds}s");
        using var response = await _http.SendAsync(request);
        if (!response.IsSuccessStatusCode) throw new BaoException((int)response.StatusCode, $"login of {user}: {(int)response.StatusCode}");
        return (string?)JsonNode.Parse(await response.Content.ReadAsStringAsync())?["wrap_info"]?["token"] ?? throw new InvalidOperationException("OpenBao returned no link");
    }

    /// <summary>501 not initialized, 503 sealed, 200 ready, 0 no connection.</summary>
    public async Task<int> Health(CancellationToken ct = default)
    {
        try { using var r = await _http.GetAsync("sys/health", ct); return (int)r.StatusCode; }
        catch (HttpRequestException) { return 0; }
    }

    /// <summary>
    /// false: OpenBao took the request and gave no answer. Not sys/health, which goes on answering while everything else hangs.
    /// This path is not audited, so it does not wait for the owner's answer to a question. No connection counts as an answer: the process ended.
    /// </summary>
    public async Task<bool> Answers(TimeSpan limit, CancellationToken ct = default)
    {
        using var end = CancellationTokenSource.CreateLinkedTokenSource(ct);
        end.CancelAfter(limit);
        try { using var r = await _http.GetAsync("sys/seal-status", end.Token); return true; }
        catch (HttpRequestException) { return true; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return false; }
    }

    public async Task WaitFor(int[] health, TimeSpan limit, CancellationToken ct = default)
    {
        var end = DateTime.UtcNow + limit;
        while (true)
        {
            var last = await Health(ct);
            if (Array.IndexOf(health, last) >= 0) return;
            if (DateTime.UtcNow > end) throw new TimeoutException($"OpenBao did not become ready (health {last})");
            await Task.Delay(100, ct);
        }
    }

    public void Dispose() => _http.Dispose();
}
