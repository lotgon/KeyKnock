namespace KeyKnock.Tray;

/// <summary>Instead of the first setup: makes the store from a backup file and the recovery phrase. Does the same as "kk restore".</summary>
sealed class RestoreForm : PagedForm
{
    /// <summary>What opens the restored store; null when nothing was restored.</summary>
    public StoreKey? Key { get; private set; }

    public RestoreForm(DataFolder data, string bao, Icon icon) : base("KeyKnock: restore from a backup", icon, 380)
    {
        var y = Page("Restore from a backup");
        y = Line("Choose the newest .kkbackup file and type the five words of your recovery phrase.", y, 28);
        TextBox file = new(), phrase = new();
        y = Row("File", file, y + 6);
        file.Width -= 110;
        var browse = new Button { Text = "Browse..." };
        browse.SetBounds(PageWidth - 24 - 100, file.Top - 2, 100, 31);
        browse.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog { Title = "Choose a backup", Filter = "KeyKnock backups|*.kkbackup" };
            if (dialog.ShowDialog(this) == DialogResult.OK) file.Text = dialog.FileName;
        };
        Controls.Add(browse);
        y = Row("Recovery phrase", phrase, y);
        phrase.Font = new Font("Consolas", 11);
        Hint(WindowsPasswordHint, y, 42);
        AcceptButton = BottomButton("Restore", 0, 150, async () =>
        {
            var (from, words) = (file.Text.Trim().Trim('"'), phrase.Text);
            StoreKey? key = null;
            await Work("Restoring...", async () => key = await Setup.Restore(data, bao, from, words, null), () =>
            {
                Log.Info("Restore window: the store is restored from " + from);
                Key = key;
                phrase.Text = "";
                MessageBox.Show(this, "Your store is restored. KeyKnock starts now.", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 162, 110, Close);
        ActiveControl = file;
    }
}
