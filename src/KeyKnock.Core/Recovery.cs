namespace KeyKnock;

/// <summary>
/// The recovery phrase and the owner password. The phrase has an account of its own in OpenBao, whose password is made
/// from the phrase and whose only right is to write the owner's account. The audit hook lets even that through only
/// while a recovery runs, and only from this process.
/// </summary>
public sealed partial class KeyKnockHost
{
    /// <summary>Who changed the owner password, for the history.</summary>
    public const string RecoveryPhrase = "recovery phrase";

    StoreKey _key = key ?? (StoreLocks.Exist(data) ? throw new InvalidOperationException("The store is locked: it opens with the owner password.") : new(null, data.LoadSecret("seal")));

    // held while the owner password is written to OpenBao and to the locks; closing KeyKnock waits for it
    readonly SemaphoreSlim _locking = new(1, 1);
    volatile bool _recovering;

    /// <summary>false: a store made before there was a phrase. Its files open with the Windows account alone, and it can not make backups.</summary>
    public bool HasPhrase => _key.Key != null;

    /// <summary>Whether KeyKnock asks for the owner password when it starts.</summary>
    public bool AsksAtStart => HasPhrase && !StoreLocks.OpensByItself(data);

    public async Task AskAtStart(bool ask)
    {
        await _locking.WaitAsync(_stop.Token);
        try
        {
            StoreLocks.OpenByItself(data, ask ? null : _key.Key ?? throw new InvalidOperationException("This store has no recovery phrase yet."));
            Record(new(DateTimeOffset.Now, AccessKind.Admin, AccessEvent.TrayUser, ask ? "the start asks for the owner password" : "the start does not ask for the owner password", "KeyKnock"));
        }
        finally { _locking.Release(); }
    }

    bool IsRecovery(AccessEvent e) => _recovering && e.Path == Setup.OwnerPath && CallerProgram.Pid(e.RemotePort) == Environment.ProcessId;

    /// <summary>Sets a new owner password, for the OpenBao page and for the start of KeyKnock.</summary>
    /// <exception cref="WrongPhraseException">Nothing was changed.</exception>
    /// <exception cref="ArgumentException">The password is too short. Nothing was changed.</exception>
    public async Task RecoverOwner(string phrase, string newPassword)
    {
        Setup.CheckOwnerPassword(newPassword);
        if (!_ready) throw new InvalidOperationException("KeyKnock is still starting, try again in a moment.");
        await SetOwnerPassword(phrase, newPassword);
    }

    internal async Task SetOwnerPassword(string phrase, string newPassword)
    {
        await _locking.WaitAsync(_stop.Token);
        try
        {
            var locks = StoreLocks.Load(data);
            (byte[] Key, string Account) opened;
            try { opened = await Task.Run(() => Phrase.Open(locks.Phrase, phrase)); }
            catch (WrongPhraseException)
            {
                Record(new(DateTimeOffset.Now, AccessKind.LoginFailed, RecoveryPhrase, "new owner password", "KeyKnock"));
                throw;
            }
            var changed = locks with { Password = await Task.Run(() => KeyLock.New(newPassword, opened.Key).Lock) };

            // no cancellation from here on: both places get the new password. After a crash in between, the phrase does it again.
            using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "new owner password" };
            await bao.Login(Setup.PhraseUser, opened.Account);
            _recovering = true;
            try { await Setup.WriteOwner(bao, newPassword); }
            finally { _recovering = false; }
            changed.Save(data);
            await bao.Send(HttpMethod.Post, "auth/token/revoke-self");
            Log.Info("The owner password is new, set with the recovery phrase");
        }
        finally { _locking.Release(); }
    }

    /// <summary>The owner forgot the password before the store was opened: OpenBao runs for a moment to take the new one.</summary>
    public static async Task<StoreKey> RecoverLocked(DataFolder data, Settings settings, string phrase, string newPassword)
    {
        Setup.CheckOwnerPassword(newPassword);
        var key = await Task.Run(() => StoreLocks.Load(data).OpenWithPhrase(phrase));
        Setup.CheckPorts(settings);
        await using var host = new KeyKnockHost(data, settings, key);
        await host.Start();
        await host.RecoverOwner(phrase, newPassword);
        return key;
    }

    /// <summary>Whether this is the owner password, before the owner writes down a new phrase.</summary>
    public async Task<bool> IsOwner(string password)
    {
        using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "new recovery phrase" };
        try { await bao.Login(Setup.OwnerUser, password); } catch (BaoException x) when (x.Status == 400) { return false; }
        await bao.Send(HttpMethod.Post, "auth/token/revoke-self");
        return true;
    }

    /// <summary>
    /// A new phrase and a new store key. Also the update of a store made by an older KeyKnock: from then on its files
    /// open only with the phrase or the owner password. Older backups still open with the older phrase.
    /// </summary>
    public async Task SetPhrase(string ownerPassword, string phrase)
    {
        await _locking.WaitAsync(_stop.Token);
        try
        {
            await _backing.WaitAsync(_stop.Token); // a backup must not mix two phrases
            try
            {
                using var owner = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "new recovery phrase" };
                await owner.Login(Setup.OwnerUser, ownerPassword);
                var (locks, key, account) = await Task.Run(() => Setup.NewLocks(phrase, ownerPassword, _key.Seal));
                await Setup.Update(owner, data);
                await Setup.WritePhraseUser(owner, account);
                locks.Save(data);
                _key = key;
                if (StoreLocks.OpensByItself(data)) StoreLocks.OpenByItself(data, key.Key);
                foreach (var old in new[] { "seal", "backup", "owner-session" }) data.DeleteSecret(old);
                await owner.Send(HttpMethod.Post, "auth/token/revoke-self");
                await CheckVersion();
                // the next one is due at once
                if (Backup is { } state) Set(state with { Last = null, LastFile = null, Checked = null, Error = null, Readable = state.Readable == null ? null : ReadableCopy.New(phrase, key.Key!) });
                Log.Info("The store has a new recovery phrase");
            }
            finally { _backing.Release(); }
        }
        finally { _locking.Release(); }
    }
}
