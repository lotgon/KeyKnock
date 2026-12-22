namespace KeyKnock.Tray;

/// <summary>The start: the store opens with the owner password. Until then nobody gets a secret.</summary>
sealed class UnlockForm : PagedForm
{
    /// <summary>null: the window was closed, KeyKnock does not start.</summary>
    public StoreKey? Key { get; private set; }

    public UnlockForm(DataFolder data, Icon icon) : base("KeyKnock", icon, 260)
    {
        MinimizeBox = true;
        var y = Page("Type the owner password");
        y = Line("Your secrets are locked. Until you type it, programs get no secrets.", y, 28);
        var password = Hidden();
        Row("Owner password", password, y + 10);
        AcceptButton = BottomButton("Open", 0, 130, async () =>
        {
            var typed = password.Text;
            StoreKey? key = null;
            await Work("Opening...", () => { key = StoreLocks.Load(data).OpenWithPassword(typed); return Task.CompletedTask; }, () => { Key = key; Close(); });
            if (IsDisposed || Key != null) return;
            password.SelectAll();
            password.Focus();
        });
        BottomButton("Exit", 142, 100, Close);
        BottomButton("Forgot the password...", PageWidth - 48 - 200, 200, () =>
        {
            using var window = new RecoverForm(async (phrase, newPassword) => Key = await KeyKnockHost.RecoverLocked(data, data.LoadSettings(), phrase, newPassword), icon);
            window.ShowDialog(this);
            if (Key != null) Close();
        });
        ActiveControl = password;
        // it opens by itself after the start of Windows: bring it to the front once
        Shown += (_, _) => { TopMost = true; Activate(); TopMost = false; };
    }
}
