using System.Diagnostics;

namespace KeyKnock.Tray;

/// <summary>Backups: the status, a backup now, and switching them on with a new backup phrase.</summary>
sealed class BackupForm : Form
{
    const int PageWidth = 640;
    readonly KeyKnockHost _host;
    readonly Font _title = new("Segoe UI Semibold", 13), _small = new("Segoe UI", 9), _mono = new("Consolas", 15);
    readonly Label _problem = new() { ForeColor = Color.Firebrick, UseMnemonic = false };
    string _folder, _phrase = "";
    bool _working;

    public BackupForm(KeyKnockHost host, Icon icon)
    {
        _host = host;
        _folder = host.Backup?.Folder ?? "";
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "KeyKnock: backups";
        Icon = icon;
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(PageWidth, 380);
        ShowFolderPage();
        // the result must be seen
        FormClosing += (_, e) => e.Cancel = _working && e.CloseReason == CloseReason.UserClosing;
    }

    int Line(string text, int y, int height, Font? font = null, Color? color = null)
    {
        Controls.Add(new Label { Text = text, Location = new Point(24, y), Size = new Size(PageWidth - 48, height), Font = font ?? Font, ForeColor = color ?? ForeColor, UseMnemonic = false });
        return y + height;
    }

    Button BottomButton(string text, int fromRight, int width, Action click)
    {
        var b = new Button { Text = text };
        b.SetBounds(PageWidth - 24 - fromRight - width, ClientSize.Height - 56, width, 36);
        b.Click += (_, _) => click();
        Controls.Add(b);
        return b;
    }

    void Page(string title)
    {
        Controls.Clear();
        _problem.Text = "";
        _problem.SetBounds(24, ClientSize.Height - 112, PageWidth - 48, 48);
        Controls.Add(_problem);
        Line(title, 18, 32, _title);
    }

    void ShowFolderPage()
    {
        Page("Backups");
        int y;
        if (_host.Backup is { } state)
        {
            y = Line(state.Text(DateTimeOffset.Now) + (state.Checked is { } c ? $"\nRestored for a check: {c.LocalDateTime:yyyy-MM-dd}" : ""), 54, 48, Font, state.IsProblem(DateTimeOffset.Now) ? Color.Firebrick : null);
            if (state.Error != null) _problem.Text = "The last try failed: " + state.Error;
            y = Line("To use another folder, or if you lost the phrase, make a new phrase. Older backups open with the old phrase only.", y + 4, 44, _small, SystemColors.GrayText);
        }
        else
            y = Line("Every night KeyKnock saves all your secrets, encrypted, into this folder. Choose one that survives this computer: " +
                     "a folder of a cloud drive, or a network share.", 54, 66);

        Controls.Add(new Label { Text = "Folder", Location = new Point(24, y + 16), Size = new Size(70, 26) });
        var folder = new TextBox { Text = _folder };
        folder.SetBounds(100, y + 12, PageWidth - 124 - 110, 28);
        folder.TextChanged += (_, _) => _folder = folder.Text.Trim();
        var browse = new Button { Text = "Browse..." };
        browse.SetBounds(PageWidth - 24 - 100, y + 10, 100, 31);
        browse.Click += (_, _) =>
        {
            using var dialog = new FolderBrowserDialog { Description = "Folder for the backups", UseDescriptionForTitle = true, InitialDirectory = _folder };
            if (dialog.ShowDialog(this) == DialogResult.OK) folder.Text = dialog.SelectedPath;
        };
        Controls.Add(folder);
        Controls.Add(browse);
        Line("Next you get a backup phrase of five words. Only it opens the backups.", y + 52, 24, _small, SystemColors.GrayText);

        var next = BottomButton(_host.Backup == null ? "Next" : "New phrase...", 0, 150, () =>
        {
            if (!Directory.Exists(_folder)) { _problem.Text = "There is no such folder."; return; }
            _phrase = BackupPhrase.New();
            ShowPhrasePage();
        });
        var close = BottomButton("Close", 162, 110, Close);
        CancelButton = close;
        AcceptButton = _host.Backup == null ? next : close; // a stray Enter must not start a new phrase
        if (_host.Backup != null) BottomButton("Back up now", 284, 150, async () => await Work("Saving...", () => Task.Run(() => _host.BackupNow()), ShowFolderPage));
    }

    void ShowPhrasePage()
    {
        Page("Your backup phrase");
        var y = Line("Write these five words down on paper or in a password manager, away from this computer:", 54, 46);
        Controls.Add(new Label
        {
            Text = _phrase, Font = _mono, TextAlign = ContentAlignment.MiddleCenter, BackColor = SystemColors.Window, BorderStyle = BorderStyle.FixedSingle,
            Location = new Point(24, y + 6), Size = new Size(PageWidth - 48, 56), UseMnemonic = false,
        });
        Line("KeyKnock does not keep the phrase. If this computer is lost and you do not have the phrase, nobody can open the backups. " +
             "You need it only to restore.", y + 76, 60, _small, SystemColors.GrayText);
        AcceptButton = null; // a stray Enter must not skip the words
        BottomButton("I wrote it down", 0, 170, ShowTypePage);
        CancelButton = BottomButton("Back", 182, 110, ShowFolderPage);
    }

    void ShowTypePage()
    {
        Page("Type the phrase");
        var y = Line("To be sure that it is written down correctly, type it from your note:", 54, 30);
        var typed = new TextBox { Font = _mono };
        typed.SetBounds(24, y + 8, PageWidth - 48, 34);
        Controls.Add(typed);
        Line("Then KeyKnock makes the first backup and restores it once into a temporary place to see that it works. This takes about half a minute.", y + 60, 44, _small, SystemColors.GrayText);
        AcceptButton = BottomButton("Switch on backups", 0, 190, async () =>
        {
            if (BackupPhrase.Normalize(typed.Text) != _phrase) { _problem.Text = "These are not the same words. Compare with your note, or go back to see them."; return; }
            await Work("Saving and checking...", () => Task.Run(() => _host.SwitchOnBackups(_folder, _phrase)), () =>
            {
                _phrase = typed.Text = "";
                MessageBox.Show(this, "Backups are on. The first one is made and was restored successfully.", "KeyKnock");
                ShowFolderPage();
            });
        });
        CancelButton = BottomButton("Back", 202, 110, ShowPhrasePage);
        ActiveControl = typed;
    }

    async Task Work(string text, Func<Task> work, Action done)
    {
        _problem.ForeColor = SystemColors.GrayText;
        _problem.Text = text;
        Busy(true);
        try
        {
            await work();
            if (IsDisposed) return;
            Busy(false);
            _problem.ForeColor = Color.Firebrick;
            done();
        }
        catch (OperationCanceledException) when (IsDisposed) { } // KeyKnock is being closed
        catch (Exception x)
        {
            Log.Error("The backup window: failed", x);
            if (IsDisposed) return;
            Busy(false);
            _problem.ForeColor = Color.Firebrick;
            _problem.Text = "It failed: " + x.Message;
        }
    }

    void Busy(bool working)
    {
        _working = UseWaitCursor = working;
        foreach (Control c in Controls) if (c is Button or TextBox) c.Enabled = !working;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _title.Dispose(); _small.Dispose(); _mono.Dispose(); }
        base.Dispose(disposing);
    }
}
