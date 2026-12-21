namespace KeyKnock;

/// <summary>
/// The owner types the owner password once an hour, not on every change. The owner's OpenBao login token
/// lives one hour (token_ttl and token_max_ttl of the owner user), and kk keeps it under DPAPI in keys\.
/// OpenBao itself refuses the token after the hour, whatever happens to the file. "kk logout" or the tray
/// menu ends the session at once by revoking the token.
/// </summary>
public static class OwnerSession
{
    public static readonly TimeSpan Length = TimeSpan.FromHours(1);
    const string SecretName = "owner-session";

    /// <summary>The owner user's login token lives one hour. Done at setup, and once for stores made before.</summary>
    public static Task LimitLogins(BaoClient owner) =>
        owner.Post($"auth/userpass/users/{Setup.OwnerUser}", new { token_ttl = "1h", token_max_ttl = "1h" });

    /// <summary>Remembers this owner login until its token expires.</summary>
    public static async Task Keep(DataFolder data, BaoClient owner)
    {
        var until = await Expiry(owner) ?? throw new InvalidOperationException("OpenBao did not say when the owner token expires");
        data.SaveSecret(SecretName, $"{until.ToUnixTimeSeconds()} {owner.Token}");
    }

    /// <summary>When the owner session ends, or null when there is none.</summary>
    public static DateTimeOffset? Until(DataFolder data)
    {
        if (Load(data) is not var (until, _) || until <= DateTimeOffset.Now) return null;
        return until;
    }

    /// <summary>Gives the client the token of a running owner session; false when there is none or OpenBao no longer takes it.</summary>
    public static async Task<bool> Resume(DataFolder data, BaoClient bao)
    {
        if (Load(data) is not var (until, token)) return false;
        if (until > DateTimeOffset.Now.AddSeconds(10))
        {
            bao.Token = token;
            // revoked or expired in OpenBao: the file does not count
            if (await Expiry(bao) is { } left && left > DateTimeOffset.Now.AddSeconds(10)) return true;
            bao.Token = null;
        }
        data.DeleteSecret(SecretName);
        return false;
    }

    /// <summary>Ends the session now: OpenBao revokes the token, the file is deleted. False when there was none.</summary>
    public static async Task<bool> End(DataFolder data, string address)
    {
        if (Load(data) is not var (_, token)) return false;
        using var bao = new BaoClient(address) { Token = token, Program = "KeyKnock", Why = "end the owner session" };
        try { await bao.Send(HttpMethod.Post, "auth/token/revoke-self"); }
        finally { data.DeleteSecret(SecretName); }
        return true;
    }

    /// <summary>When the client's token expires; null when OpenBao does not take it or it never expires.</summary>
    public static async Task<DateTimeOffset?> Expiry(BaoClient bao)
    {
        var (status, body) = await bao.Send(HttpMethod.Get, "auth/token/lookup-self");
        if (status != 200 || body?["data"]?["ttl"] is not { } ttl) return null;
        var seconds = (long)ttl;
        return seconds > 0 ? DateTimeOffset.Now.AddSeconds(seconds) : null;
    }

    static (DateTimeOffset Until, string Token)? Load(DataFolder data)
    {
        if (!data.HasSecret(SecretName)) return null;
        var parts = data.LoadSecret(SecretName).Split(' ', 2);
        if (parts.Length != 2 || !long.TryParse(parts[0], out var seconds)) { data.DeleteSecret(SecretName); return null; }
        return (DateTimeOffset.FromUnixTimeSeconds(seconds).ToLocalTime(), parts[1]);
    }
}
