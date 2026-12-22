namespace KeyKnock.Tray;

/// <summary>Backups: the status, a backup now, and the folder.</summary>
sealed class BackupForm : PagedForm
{
    readonly KeyKnockHost _host;
    readonly TextBox _folder = new();

    public BackupForm(KeyKnockHost host, Icon icon) : base("KeyKnock: backups", icon, 340)
    {
        _host = host;
        _folder.Text = host.Backup?.Folder;
        ShowPage();
    }

    void ShowPage()
    {
        var y = Page("Backups");
        if (_host.Backup is { } state)
        {
            y = Line(state.Text(DateTimeOffset.Now) + (state.Checked is { } c ? $"\nRestored for a check: {c.LocalDateTime:yyyy-MM-dd}" : ""), y, 48, Font, state.IsProblem(DateTimeOffset.Now) ? Color.Firebrick : null);
            if (state.Error != null) Say("The last try failed: " + state.Error);
        }
        else
            y = Line("Every night KeyKnock saves all your secrets, encrypted, into this folder. Choose one that survives this computer: " +
                     "a folder of a cloud drive, or a network share.", y, 48);

        Controls.Add(new Label { Text = "Folder", Location = new Point(24, y + 16), Size = new Size(70, 26) });
        _folder.SetBounds(100, y + 12, PageWidth - 124 - 110, 28);
        var browse = new Button { Text = "Browse..." };
        browse.SetBounds(PageWidth - 24 - 100, y + 10, 100, 31);
        browse.Click += (_, _) =>
        {
            using var dialog = new FolderBrowserDialog { Description = "Folder for the backups", UseDescriptionForTitle = true, InitialDirectory = _folder.Text };
            if (dialog.ShowDialog(this) == DialogResult.OK) _folder.Text = dialog.SelectedPath;
        };
        Controls.Add(_folder);
        Controls.Add(browse);
        Hint("Your recovery phrase opens the backups, nothing else does. KeyKnock restores the first one, and then one a week, into a temporary place to see that it works.", y + 52, 42);

        var close = BottomButton("Close", 202, 110, Close);
        CancelButton = close;
        var use = BottomButton(_host.Backup == null ? "Switch on backups" : "Use this folder", 0, 190, async () =>
        {
            var folder = _folder.Text.Trim().Trim('"');
            if (!Directory.Exists(folder)) { Say("There is no such folder."); return; }
            await Work("Saving and checking, about half a minute...", () => _host.SwitchOnBackups(folder), () =>
            {
                MessageBox.Show(this, "Backups are on. The first one is made and was restored successfully.", "KeyKnock");
                ShowPage();
            });
        });
        AcceptButton = _host.Backup == null ? use : close;
        if (_host.Backup != null) BottomButton("Back up now", 324, 150, async () => await Work("Saving...", () => _host.BackupNow(), ShowPage));
    }
}
