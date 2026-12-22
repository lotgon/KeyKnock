namespace KeyKnock.Tray;

/// <summary>Everything the owner sets up once: a list of pages on the left, the chosen page on the right.</summary>
sealed class SettingsForm : PagedForm
{
    const int ListWidth = 190;

    readonly KeyKnockHost _host;
    readonly Icon _icon;
    readonly TextBox _folder = new();
    readonly Panel _list = new() { BackColor = SystemColors.Window };
    readonly (Button Button, Action Show)[] _pages;
    readonly Font _chosen;
    Form? _window; // the phrase or the new password, opened from here

    public SettingsForm(KeyKnockHost host, Icon icon) : base("KeyKnock: settings", icon, 400, ListWidth + 24)
    {
        (_host, _icon) = (host, icon);
        MinimizeBox = true;
        _chosen = new Font(Font, FontStyle.Bold);
        _folder.Text = host.Backup?.Folder;
        _folder.TextChanged += (_, _) => ShowFolderButton();
        _list.SetBounds(0, 0, ListWidth, ClientSize.Height);
        _pages = [Entry("General", 0, ShowGeneral), Entry("Backups", 1, ShowBackups), Entry("Password and phrase", 2, ShowPassword)];
        // the page that needs the owner comes first
        if (!host.HasPhrase) ShowPassword();
        else if (BackupsNeedOwner) ShowBackups();
        else ShowGeneral();
    }

    bool BackupsNeedOwner => _host.Backup?.IsProblem(DateTimeOffset.Now) ?? true;

    (Button, Action) Entry(string text, int row, Action show)
    {
        var b = new Button { Text = text, FlatStyle = FlatStyle.Flat, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(10, 0, 0, 0) };
        b.FlatAppearance.BorderSize = 0;
        b.SetBounds(0, 14 + row * 40, ListWidth, 40);
        b.Click += (_, _) => show();
        _list.Controls.Add(b);
        return (b, show);
    }

    int Show(int page, string title)
    {
        var y = Page(title);
        Controls.Add(_list);
        for (var i = 0; i < _pages.Length; i++)
        {
            _pages[i].Button.Font = i == page ? _chosen : Font;
            _pages[i].Button.BackColor = i == page ? SystemColors.Control : SystemColors.Window;
        }
        _pages[1].Button.ForeColor = BackupsNeedOwner ? Color.Firebrick : ForeColor;
        ActiveControl = _pages[page].Button;
        return y;
    }

    Button ButtonAt(string text, int x, int y, int width, Action click)
    {
        var b = new Button { Text = text };
        b.SetBounds(ListWidth + 24 + x, y, width, 34);
        b.Click += (_, _) => click();
        Controls.Add(b);
        return b;
    }

    void ShowGeneral()
    {
        var y = Show(0, "General");
        var autostart = new CheckBox { Text = "Start KeyKnock with Windows", Checked = TrayContext.Autostart };
        autostart.SetBounds(ListWidth + 24, y, 400, 28);
        autostart.CheckedChanged += (_, _) => TrayContext.Autostart = autostart.Checked;
        Controls.Add(autostart);
        y = Hint("While KeyKnock does not run, or waits for the owner password, no program gets a secret.", y + 30, 44);
        y = Line("The key icon near the clock", y + 6, 26);
        y = Hint("Windows may hide it: switch KeyKnock on under \"Other system tray icons\".", y, 26);
        ButtonAt("Open the taskbar settings", 0, y + 4, 220, SetupForm.OpenTaskbarSettings);
    }

    void ShowBackups()
    {
        var y = Show(1, "Backups");
        if (!_host.HasPhrase)
        {
            y = Line("Only your recovery phrase opens a backup, so the phrase comes first.", y, 32);
            ButtonAt("Make a recovery phrase...", 0, y + 4, 220, MakePhrase);
            return;
        }
        if (_host.Backup is { } state)
        {
            y = Line(state.Text(DateTimeOffset.Now) + (state.Checked is { } c ? $"\nRestored for a check: {c.LocalDateTime:yyyy-MM-dd}" : ""), y, 48, Font, state.IsProblem(DateTimeOffset.Now) ? Color.Firebrick : null);
            if (state.Error != null) Say("The last try failed: " + state.Error);
        }
        else
            y = Line("Backups are off. Choose a folder that survives this computer: a folder of a cloud drive, or a network share. " +
                     "Every night KeyKnock saves all your secrets there, encrypted.", y, 48);

        Controls.Add(new Label { Text = "Folder", Location = new Point(ListWidth + 24, y + 16), Size = new Size(70, 26) });
        _folder.SetBounds(ListWidth + 100, y + 12, PageWidth - 124 - 110, 28);
        Controls.Add(_folder);
        ButtonAt("Browse...", PageWidth - 48 - 100, y + 9, 100, () =>
        {
            using var dialog = new FolderBrowserDialog { Description = "Folder for the backups", UseDescriptionForTitle = true, InitialDirectory = _folder.Text };
            if (dialog.ShowDialog(this) == DialogResult.OK) _folder.Text = dialog.SelectedPath;
        });
        Hint("Your recovery phrase opens the backups, nothing else does. KeyKnock restores the first one, and then one a week, into a temporary place to see that it works.\n\n" +
             "On a new computer: install KeyKnock and choose \"Restore from a backup...\" in its first window.", y + 54, 84);

        _use = BottomButton(_host.Backup == null ? "Switch on backups" : "Use this folder", 0, 190, async () =>
        {
            if (!Directory.Exists(Folder)) { Say("There is no such folder."); return; }
            var folder = Folder;
            await Work("Saving and checking, about half a minute...", () => _host.SwitchOnBackups(folder), () =>
            {
                ShowBackups();
                Say("Backups are on. The first one is made and was restored successfully.", problem: false);
            });
        });
        _now = _host.Backup == null ? null : BottomButton("Back up now", 0, 150, async () => await Work("Saving...", () => _host.BackupNow(), ShowBackups));
        ShowFolderButton();
    }

    Button? _use, _now;
    string Folder => _folder.Text.Trim().Trim('"');

    /// <summary>There is something to press only for a folder that is not in use yet.</summary>
    void ShowFolderButton()
    {
        if (_use == null) return;
        _use.Visible = Folder.Length > 0 && !string.Equals(Folder, _host.Backup?.Folder, StringComparison.OrdinalIgnoreCase);
        if (_now != null) _now.Left = _use.Visible ? _use.Left - 12 - _now.Width : _use.Right - _now.Width;
    }

    void ShowPassword()
    {
        var y = Show(2, "Password and phrase");
        y = Line("Owner password", y, 26, _chosen);
        if (_host.HasPhrase)
        {
            y = Line("KeyKnock asks for it once after every start of the computer. A new one needs your recovery phrase, also when you forgot the old one.", y, 46);
            ButtonAt("New password...", 0, y + 4, 220, () => Open(() => new RecoverForm(_host.RecoverOwner, _icon)));
            y += 56;
        }
        else
            y = Line("It opens the OpenBao page. Once there is a recovery phrase, KeyKnock also asks for it after every start of the computer.", y, 56);
        y = Line("Recovery phrase", y, 26, _chosen);
        y = Line(_host.HasPhrase
            ? "Five words on paper bring everything back. Make new ones when you lost them, or when somebody has seen them."
            : "There is none yet. Five words on paper bring back a forgotten password, and all secrets when this computer is lost.", y, 46);
        ButtonAt(_host.HasPhrase ? "New phrase..." : "Make a recovery phrase...", 0, y + 4, 220, MakePhrase);
    }

    public void MakePhrase() => Open(() => new PhraseForm(_host, _icon));

    /// <summary>One window at a time, and not a modal one: a question about a secret must stay answerable.</summary>
    void Open(Func<Form> make)
    {
        if (_window is not { IsDisposed: false })
        {
            var had = _host.HasPhrase;
            _window = make();
            _window.StartPosition = FormStartPosition.Manual;
            _window.Location = new Point(Left + (Width - _window.Width) / 2, Top + 40);
            _window.FormClosed += (_, _) =>
            {
                if (IsDisposed || Disposing) return;
                if (_host.HasPhrase && !had) ShowBackups(); // the next step
                else ShowPassword();
            };
            _window.Show(this);
        }
        _window.Activate();
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing) { _chosen.Dispose(); _list.Dispose(); }
    }
}
