namespace KeyKnock.Tray;

/// <summary>The start of a store that still has an owner password. It is typed once more, then KeyKnock gives it up.</summary>
sealed class UnlockForm : PagedForm
{
    /// <summary>null: the window was closed, KeyKnock does not start.</summary>
    public StoreKey? Key { get; private set; }

    /// <summary>What was typed, for <see cref="KeyKnockHost.DropPassword"/>. null: the phrase removed the password already.</summary>
    public string? Typed { get; private set; }

    public UnlockForm(DataFolder data, Icon icon) : base("KeyKnock", icon, 290)
    {
        MinimizeBox = true;
        var y = Page("The owner password, for the last time");
        y = Line("KeyKnock works without a password now. Type it once more: from then on KeyKnock opens by itself after you log in to Windows. Until you type it, programs get no secrets.", y, 48);
        var password = Hidden();
        Row("Owner password", password, y + 10);
        AcceptButton = BottomButton("Open", 0, 130, async () =>
        {
            var typed = password.Text;
            StoreKey? key = null;
            await Work("Opening...", () => { key = StoreLocks.Load(data).OpenWithPassword(typed); return Task.CompletedTask; }, () => { (Key, Typed) = (key, typed); Close(); });
            if (IsDisposed || Key != null) return;
            password.SelectAll();
            password.Focus();
        });
        BottomButton("Exit", 142, 100, Close);
        BottomButton("Forgot the password...", PageWidth - 48 - 200, 200, () =>
        {
            using var window = new RecoverForm(async phrase => Key = await KeyKnockHost.RecoverLocked(data, data.LoadSettings(), phrase, null), icon);
            window.ShowDialog(this);
            if (Key != null) Close();
        });
        ActiveControl = password;
        // it opens by itself after the start of Windows: bring it to the front once
        Shown += (_, _) => { TopMost = true; Activate(); TopMost = false; };
    }
}
