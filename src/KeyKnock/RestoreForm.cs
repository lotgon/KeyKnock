namespace KeyKnock.Tray;

/// <summary>Instead of the first setup: makes the store from a backup file and its phrase. Does the same as "kk restore".</summary>
sealed class RestoreForm : Form
{
    const int PageWidth = 640;
    readonly Font _small = new("Segoe UI", 9), _mono = new("Consolas", 12);
    readonly TextBox _file = new(), _phrase = new();
    readonly Label _problem = new() { ForeColor = Color.Firebrick, UseMnemonic = false };
    readonly Button _restore = new() { Text = "Restore" };
    bool _working;

    public RestoreForm(DataFolder data, string bao, Icon icon)
    {
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "KeyKnock: restore from a backup";
        Icon = icon;
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(PageWidth, 300);
        Controls.Add(new Label { Text = "Choose the newest .kkbackup file and type the five words of your backup phrase.", Location = new Point(24, 18), Size = new Size(PageWidth - 48, 46), UseMnemonic = false });
        Controls.Add(new Label { Text = "File", Location = new Point(24, 74), Size = new Size(80, 26) });
        _file.SetBounds(110, 70, PageWidth - 134 - 110, 28);
        var browse = new Button { Text = "Browse..." };
        browse.SetBounds(PageWidth - 24 - 100, 68, 100, 31);
        browse.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog { Title = "Choose a backup", Filter = "KeyKnock backups|*.kkbackup" };
            if (dialog.ShowDialog(this) == DialogResult.OK) _file.Text = dialog.FileName;
        };
        Controls.Add(new Label { Text = "Phrase", Location = new Point(24, 116), Size = new Size(80, 26) });
        _phrase.SetBounds(110, 112, PageWidth - 134, 30);
        _phrase.Font = _mono;
        Controls.Add(new Label
        {
            Text = "Your owner password and recovery key are the ones from the time of the backup.",
            Location = new Point(24, 152), Size = new Size(PageWidth - 48, 24), Font = _small, ForeColor = SystemColors.GrayText, UseMnemonic = false,
        });
        _problem.SetBounds(24, 182, PageWidth - 48, 48);
        _restore.SetBounds(PageWidth - 24 - 150, 244, 150, 36);
        _restore.Click += async (_, _) => await Restore(data, bao);
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        cancel.SetBounds(PageWidth - 24 - 150 - 12 - 110, 244, 110, 36);
        Controls.AddRange([_file, browse, _phrase, _problem, _restore, cancel]);
        AcceptButton = _restore;
        CancelButton = cancel;
        FormClosing += (_, e) => e.Cancel = _working && e.CloseReason == CloseReason.UserClosing;
    }

    async Task Restore(DataFolder data, string bao)
    {
        _problem.Text = "";
        _working = UseWaitCursor = true;
        _restore.Enabled = _file.Enabled = _phrase.Enabled = false;
        _restore.Text = "Restoring...";
        var (file, phrase) = (_file.Text.Trim().Trim('"'), _phrase.Text);
        try
        {
            await Task.Run(() => Setup.Restore(data, bao, file, phrase));
            Log.Info("Restore window: the store is restored from " + file);
            _phrase.Text = "";
            _working = false;
            MessageBox.Show(this, "Your store is restored. KeyKnock starts now.", "KeyKnock");
            DialogResult = DialogResult.OK;
        }
        catch (Exception x)
        {
            Log.Error("Restore window: not restored", x);
            _problem.Text = x.Message;
        }
        finally
        {
            _working = UseWaitCursor = false;
            _restore.Enabled = _file.Enabled = _phrase.Enabled = true;
            _restore.Text = "Restore";
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _small.Dispose(); _mono.Dispose(); }
        base.Dispose(disposing);
    }
}
