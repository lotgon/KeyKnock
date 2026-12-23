namespace KeyKnock;

/// <summary>Somebody changed the owner's password on the OpenBao page.</summary>
public sealed class OtherPasswordException(Exception inner)
    : Exception("OpenBao has another owner password than KeyKnock. Your recovery phrase sets it right.", inner);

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

    /// <summary>false: KeyKnock made a random password and keeps it; the owner has only the phrase.</summary>
    public bool HasPassword => StoreLocks.SavedOwnerPassword(data) == null;

    /// <summary>
    /// The address of the OpenBao page. Without an owner password it is a link that logs in: it works once and for a minute,
    /// because the browser gets it on its command line and keeps it in its history.
    /// </summary>
    public async Task<string> PageLink()
    {
        var page = settings.Address + "/ui/";
        if (StoreLocks.SavedOwnerPassword(data) is not { } password) return page;
        using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "the OpenBao page" };
        // "logout" first: with an old login in the browser the page would not take the link
        CheckServer();
        try { return page + "vault/logout?wrapped_token=" + await bao.LoginOnce(Setup.OwnerUser, password, TimeSpan.FromMinutes(1)); }
        catch (BaoException x) when (x.Status == 400)
        {
            throw new OtherPasswordException(x);
        }
    }

    bool IsRecovery(AccessEvent e) => _recovering && e.Path == Setup.OwnerPath && CallerProgram.Pid(e.Client, settings.Port) == Environment.ProcessId;

    /// <summary>Sets a new owner password, for the OpenBao page and for the start of KeyKnock.</summary>
    /// <param name="newPassword">null: none, KeyKnock opens by itself.</param>
    /// <exception cref="WrongPhraseException">Nothing was changed.</exception>
    /// <exception cref="ArgumentException">The password is too short. Nothing was changed.</exception>
    public async Task RecoverOwner(string phrase, string? newPassword)
    {
        if (newPassword != null) Setup.CheckOwnerPassword(newPassword);
        if (!_ready) throw new InvalidOperationException("KeyKnock is still starting, try again in a moment.");
        await SetOwnerPassword(phrase, newPassword);
    }

    internal async Task SetOwnerPassword(string phrase, string? newPassword)
    {
        var password = newPassword ?? DataFolder.NewPassword();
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
            var changed = locks with { Password = await Task.Run(() => KeyLock.New(password, opened.Key).Lock) };

            // no cancellation from here on: both places get the new password. After a crash in between, the phrase does it again.
            using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "new owner password" };
            await Login(bao, Setup.PhraseUser, opened.Account);
            _recovering = true;
            try { await Setup.WriteOwner(bao, password); }
            finally { _recovering = false; }
            changed.Save(data);
            if (newPassword == null) StoreLocks.OpenByItself(data, opened.Key, password); else StoreLocks.OpenWithPasswordOnly(data);
            await bao.Send(HttpMethod.Post, "auth/token/revoke-self");
            Log.Info(newPassword == null ? "The store works without an owner password now, set with the recovery phrase" : "The owner password is new, set with the recovery phrase");
        }
        finally { _locking.Release(); }
    }

    /// <summary>
    /// The first version has no owner password. A store that still has one gives it up right after it was typed at the start,
    /// so it is typed for the last time and nobody needs the phrase for it.
    /// </summary>
    /// <returns>false: OpenBao has another password, changed on its page. The start does not ask any more, the phrase does the rest.</returns>
    public async Task<bool> DropPassword(string ownerPassword)
    {
        await _locking.WaitAsync(_stop.Token);
        try
        {
            var key = _key.Key ?? throw new InvalidOperationException("The store has no recovery phrase yet.");
            using var bao = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "no owner password any more" };
            try { await Login(bao, Setup.OwnerUser, ownerPassword); }
            catch (BaoException x) when (x.Status == 400)
            {
                StoreLocks.OpenByItself(data, key, null);
                Log.Warn("The store opens by itself now, but OpenBao has another owner password: the recovery phrase removes it");
                return false;
            }
            var password = DataFolder.NewPassword();
            var changed = StoreLocks.Load(data) with { Password = await Task.Run(() => KeyLock.New(password, key).Lock) };
            // no cancellation from here on, as in SetOwnerPassword
            await Setup.WriteOwner(bao, password);
            changed.Save(data);
            StoreLocks.OpenByItself(data, key, password);
            await bao.Send(HttpMethod.Post, "auth/token/revoke-self");
            Log.Info("The store works without an owner password now");
            await CheckVersion(); // an older store: now KeyKnock can give its account the rights it lacks
            await TryReloadAsk();
            return true;
        }
        finally { _locking.Release(); }
    }

    /// <summary>The owner forgot the password before the store was opened: OpenBao runs for a moment to take the new one.</summary>
    public static async Task<StoreKey> RecoverLocked(DataFolder data, Settings settings, string phrase, string? newPassword)
    {
        if (newPassword != null) Setup.CheckOwnerPassword(newPassword);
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
        try { await Login(bao, Setup.OwnerUser, password); } catch (BaoException x) when (x.Status == 400) { return false; }
        await bao.Send(HttpMethod.Post, "auth/token/revoke-self");
        return true;
    }

    async Task PhraseHolds(string but, Func<Task> rest)
    {
        try { await rest(); }
        catch (Exception x)
        {
            Log.Error("The new phrase holds, but " + but, x);
            Problem?.Invoke($"The new recovery phrase holds, keep it. But {but}. {x.Message}");
        }
    }

    /// <summary>
    /// A new phrase and a new store key. Also the update of a store made by an older KeyKnock: from then on its files
    /// open only with the phrase or the owner password. Older backups still open with the older phrase.
    /// </summary>
    /// <param name="ownerPassword">null for a store that works without one.</param>
    public async Task SetPhrase(string? ownerPassword, string phrase)
    {
        await _locking.WaitAsync(_stop.Token);
        try
        {
            await _backing.WaitAsync(_stop.Token); // a backup must not mix two phrases
            try
            {
                var saved = StoreLocks.SavedOwnerPassword(data);
                ownerPassword ??= saved ?? throw new ArgumentException("The owner password is missing.");
                using var owner = new BaoClient(settings.Address) { Program = "KeyKnock", Why = "new recovery phrase" };
                await Login(owner, Setup.OwnerUser, ownerPassword);
                var (locks, key, account) = await Task.Run(() => Setup.NewLocks(phrase, ownerPassword, _key.Seal));
                await Setup.Update(owner, data);
                await Setup.WritePhraseUser(owner, account);
                locks.Save(data);
                _key = key;
                // From here on only the new phrase opens the store, so nothing below may look like a failure of it.
                await PhraseHolds("KeyKnock can not open the store by itself: the next start needs the phrase", () =>
                {
                    if (StoreLocks.OpensByItself(data)) StoreLocks.OpenByItself(data, key.Key!, saved);
                    foreach (var old in new[] { "seal", "backup", "owner-session" }) data.DeleteSecret(old);
                    return Task.CompletedTask;
                });
                // the next one is due at once
                await PhraseHolds("the settings of the backups could not be saved: switch them on again", () =>
                {
                    if (Backup is { } state) Set(state with { Last = null, LastFile = null, Checked = null, Error = null, Readable = state.Readable == null ? null : ReadableCopy.New(phrase, key.Key!) });
                    return Task.CompletedTask;
                });
                await PhraseHolds("KeyKnock could not look at the store again: restart it", async () =>
                {
                    await owner.Send(HttpMethod.Post, "auth/token/revoke-self");
                    await CheckVersion();
                });
                Log.Info("The store has a new recovery phrase");
            }
            finally { _backing.Release(); }
        }
        finally { _locking.Release(); }
    }
}
