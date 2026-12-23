namespace KeyKnock.Tray;

/// <summary>Instead of the first setup: makes the store from a backup file and the recovery phrase. Does the same as "kk restore".</summary>
sealed class RestoreForm : PagedForm
{
    /// <summary>What opens the restored store; null when nothing was restored.</summary>
    public StoreKey? Key { get; private set; }

    public RestoreForm(DataFolder data, string bao, Icon icon) : base("KeyKnock: restore from a backup", icon, 470)
    {
        var y = Page("Restore from a backup");
        y = Line("Choose the newest .kkbackup file and type the five words of your recovery phrase.", y, 28);
        TextBox file = new(), phrase = new(), password = Hidden(), again = Hidden();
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
        y = Row("New owner password", password, y);
        y = Row("Once more", again, y);
        y = Hint(Setup.PasswordHint, y, 42);
        Hint(NoPasswordHint, y, 40);
        AcceptButton = BottomButton("Restore", 0, 150, async () =>
        {
            if (PasswordProblem(password, again) is { } problem) { Say(problem); return; }
            var (from, words, text) = (file.Text.Trim().Trim('"'), phrase.Text, Chosen(password));
            StoreKey? key = null;
            await Work("Restoring...", async () => key = await Setup.Restore(data, bao, from, words, text), () =>
            {
                Log.Info("Restore window: the store is restored from " + from);
                Key = key;
                phrase.Text = password.Text = again.Text = "";
                MessageBox.Show(this, "Your store is restored. KeyKnock starts now.", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 162, 110, Close);
        ActiveControl = file;
    }
}
