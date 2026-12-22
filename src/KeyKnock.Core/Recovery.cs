using System.Text;

namespace KeyKnock;

/// <summary>
/// A new owner password with the recovery key. OpenBao gives a root token for the recovery key, but its
/// endpoint for that is off by default, so OpenBao runs with it only while a recovery runs. The audit hook
/// lets nothing but the steps below through, and only from this process: neither the endpoint nor a root
/// token is of use to another program.
/// </summary>
public sealed partial class KeyKnockHost
{
    /// <summary>Who changed the owner password, for the history.</summary>
    public const string RecoveryKey = "recovery key";

    const string Attempt = "sys/generate-root/attempt", GiveKey = "sys/generate-root/update", Revoke = "auth/token/revoke-self";
    static readonly HashSet<string> RecoveryPaths = [Attempt, GiveKey, Setup.OwnerPath, Revoke];

    // held while OpenBao is restarted for a recovery
    readonly SemaphoreSlim _restarting = new(1, 1);
    volatile bool _recovering;

    // By the connection and not by a header: an older store does not show KeyKnock's change number in the audit records.
    bool IsRecovery(AccessEvent e) => _recovering && RecoveryPaths.Contains(e.Path) && CallerProgram.Pid(e.RemotePort) == Environment.ProcessId;

    /// <summary>
    /// Sets a new owner password. Programs get no secrets for the few seconds it takes, because OpenBao restarts twice.
    /// </summary>
    /// <returns>false: this is not the recovery key of this store, nothing was changed.</returns>
    /// <exception cref="ArgumentException">The text can not be a recovery key, or the password is too short. Nothing was done.</exception>
    public async Task<bool> RecoverOwner(string recoveryKey, string newPassword)
    {
        if (newPassword.Length < Setup.MinOwnerPassword) throw new ArgumentException($"The owner password must have at least {Setup.MinOwnerPassword} characters.");
        var key = CheckRecoveryKey(recoveryKey);
        if (!_ready) throw new InvalidOperationException("KeyKnock is still starting, try again in a moment.");

        await _changing.WaitAsync(_stop.Token);
        try
        {
            await _restarting.WaitAsync(_stop.Token);
            try
            {
                Log.Info("Recovery of the owner password: OpenBao restarts with the generate-root endpoint");
                bool done;
                try
                {
                    await RestartServer(generateRoot: true);
                    _recovering = true;
                    done = await SetOwnerPassword(key, newPassword);
                }
                catch (Exception x) when (x is not OperationCanceledException) { Log.Error("The recovery failed", x); throw; }
                finally
                {
                    _recovering = false;
                    if (!_stop.IsCancellationRequested) await RestartServer(generateRoot: false);
                }
                Log.Info(done ? "Recovery: the owner password is new, the root token is revoked" : "Recovery: wrong recovery key, nothing was changed");
                return done;
            }
            finally { _restarting.Release(); }
        }
        finally { _changing.Release(); }
    }

    /// <summary>The key as OpenBao takes it. A typing mistake that shows is reported before OpenBao is restarted.</summary>
    static string CheckRecoveryKey(string text)
    {
        var key = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        var bytes = new byte[64];
        return Convert.TryFromBase64String(key, bytes, out var length) && length == 32 ? key
            : throw new ArgumentException("This is not a recovery key: it has 44 characters and ends with \"=\". Capital and small letters matter.");
    }

    async Task RestartServer(bool generateRoot)
    {
        if (_server != null) await _server.DisposeAsync();
        StartServer(generateRoot);
        await Bao.WaitFor([200], TimeSpan.FromSeconds(60), _stop.Token);
    }

    async Task<bool> SetOwnerPassword(string key, string newPassword)
    {
        using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "new owner password" };
        var attempt = await bao.Must(HttpMethod.Put, Attempt, new { }, _stop.Token);
        var (status, given) = await bao.Send(HttpMethod.Put, GiveKey, new { key, nonce = (string?)attempt?["nonce"] }, _stop.Token);
        if (status == 400)
        {
            // OpenBao's own audit record does not say that the key was wrong
            Record(new(DateTimeOffset.Now, AccessKind.LoginFailed, RecoveryKey, "new owner password", "KeyKnock"));
            return false;
        }
        if (status >= 300) throw new BaoException(status, $"giving the recovery key: {status}");
        bao.Token = Decode((string?)given?["encoded_token"] ?? "", (string?)attempt?["otp"] ?? "");
        try { await Setup.WriteOwner(bao, newPassword, _stop.Token); }
        finally
        {
            // also when KeyKnock is just being closed
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await bao.Post(Revoke, null, limit.Token);
        }
        return true;
    }

    /// <summary>OpenBao returns the root token XORed with the one-time password of the attempt, in base64 without padding.</summary>
    static string Decode(string encoded, string otp)
    {
        var bytes = Convert.FromBase64String(encoded.PadRight((encoded.Length + 3) / 4 * 4, '='));
        if (bytes.Length == 0 || bytes.Length != otp.Length) throw new InvalidOperationException("OpenBao returned no root token");
        for (var i = 0; i < bytes.Length; i++) bytes[i] ^= (byte)otp[i];
        return Encoding.ASCII.GetString(bytes);
    }
}
