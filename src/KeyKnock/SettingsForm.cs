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

    public SettingsForm(KeyKnockHost host, Icon icon) : base("KeyKnock: settings", icon, 510, ListWidth + 24)
    {
        (_host, _icon) = (host, icon);
        MinimizeBox = true;
        _chosen = new Font(Font, FontStyle.Bold);
        _folder.Text = host.Backup?.Folder;
        _folder.TextChanged += (_, _) => ShowFolderButton();
        _list.SetBounds(0, 0, ListWidth, ClientSize.Height);
        _pages = [Entry("General", 0, ShowGeneral), Entry("Backups", 1, ShowBackups), Entry("Recovery phrase", 2, ShowPhrase), Entry("Permissions", 3, ShowPermissions)];
        // the page that needs the owner comes first
        if (!host.HasPhrase) ShowPhrase();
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
        y = Hint("While KeyKnock does not run, no program gets a secret.", y + 28, 30);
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
        y = Hint("Only your recovery phrase opens these backups. KeyKnock restores the first one, and then at least one a week, into a temporary place to see that it works. " +
             "On a new computer: install KeyKnock and choose \"Restore from a backup...\" in its first window.", y + 50, 62);
        if (_host.Backup != null) ShowReadable(y + 8);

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

    void ShowReadable(int y)
    {
        var on = _host.Backup?.Readable != null;
        y = Line("A copy that opens without KeyKnock" + (on ? ": on" : ": off"), y, 26, _chosen);
        y = Line(on ? "Next to every backup there is a 7z archive with all secrets as plain text. It opens with 7-Zip and your recovery phrase."
            : "All secrets as plain text in a 7z archive. It opens with 7-Zip and your recovery phrase, so a mistake in KeyKnock can not take them away.", y, 46);
        if (!on) ButtonAt("Switch on...", 0, y + 2, 150, () => Open(() => new ReadableForm(_host, _icon), ShowBackups));
        else ButtonAt("Switch off", 0, y + 2, 150, async () => await Work("Working...", _host.SwitchOffReadable, () =>
        {
            ShowBackups();
            Say("No more readable copies. The files made until now are still in the folder.", problem: false);
        }));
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

    void ShowPhrase()
    {
        var y = Show(2, "Recovery phrase");
        y = Line(_host.HasPhrase
            ? "Five words on paper bring everything back. Make new ones when you lost them, or when somebody has seen them."
            : "There is none yet. Five words on paper bring back all secrets, also when this computer is lost.", y, 46);
        ButtonAt(_host.HasPhrase ? "New phrase..." : "Make a recovery phrase...", 0, y + 4, 220, MakePhrase);
        if (!_host.HasPhrase || !_host.HasPassword) return;
        y = Line("Your store still has an owner password", y + 62, 26, _chosen);
        y = Line("KeyKnock works without one now. The recovery phrase removes it.", y, 28);
        ButtonAt("Remove the password...", 0, y + 4, 220, RemovePassword);
    }

    ListView? _permissions;

    public void ShowPermissions()
    {
        var y = Show(3, "Permissions");
        y = Line("These programs read these records without a question.", y, 28);
        var list = _permissions = new ListView { View = View.Details, FullRowSelect = true, HideSelection = false, ShowItemToolTips = true };
        list.SetBounds(ListWidth + 24, y, PageWidth - 48, 250);
        foreach (var (name, width) in new[] { ("Program", 250), ("Record", 220), ("Until", 95) }) list.Columns.Add(name, width);
        Controls.Add(list);
        Hint("After \"Take back\" the next read asks again; what the program has read stays known to it. A program of your Windows account can pretend to be " +
             "another one, so this keeps order and is not a wall.", y + 256, 48);
        var back = BottomButton("Take back", 0, 150, async () =>
        {
            Permission[] chosen = [.. list.SelectedItems.Cast<ListViewItem>().Select(i => (Permission)i.Tag!)];
            await Work("Working...", async () => { foreach (var p in chosen) await _host.TakeBack(p); }, ShowPermissions);
        });
        back.Enabled = false;
        list.SelectedIndexChanged += (_, _) => back.Enabled = list.SelectedItems.Count > 0;
        FillPermissions();
    }

    /// <summary>The list on the screen follows; what the owner has chosen in it stays chosen.</summary>
    public void PermissionsChanged()
    {
        if (_permissions is { IsDisposed: false, Parent: not null }) FillPermissions();
    }

    void FillPermissions()
    {
        var list = _permissions!;
        Permission[] chosen = [.. list.SelectedItems.Cast<ListViewItem>().Select(i => (Permission)i.Tag!)];
        list.BeginUpdate();
        list.Items.Clear();
        foreach (var p in _host.Permissions)
            list.Items.Add(new ListViewItem([T.AppInList(p.App), p.Record, p.Until is { } u ? $"{u.LocalDateTime:HH:mm}" : "always"])
            {
                Tag = p, ToolTipText = $"{p.App}\naccount {p.Who}, allowed {p.Since.LocalDateTime:yyyy-MM-dd HH:mm}", Selected = chosen.Contains(p),
            });
        list.EndUpdate();
    }

    public void MakePhrase() => Open(() => new PhraseForm(_host, _icon), ShowPhrase);

    /// <summary>For a password that is forgotten, or that was changed on the OpenBao page.</summary>
    public void RemovePassword() => Open(() => new RecoverForm(phrase => _host.RecoverOwner(phrase, null), _icon), ShowPhrase);

    /// <summary>One window at a time, and not a modal one: a question about a secret must stay answerable.</summary>
    /// <param name="after">The page to show again when it is closed.</param>
    void Open(Func<Form> make, Action after)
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
                else after();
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
