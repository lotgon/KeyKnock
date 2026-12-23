namespace KeyKnock.Tray;

/// <summary>The recovery phrase sets a new owner password, or removes it.</summary>
sealed class RecoverForm : PagedForm
{
    /// <param name="recover">Gets the phrase and the new password, null for none.</param>
    /// <param name="remove">Only the phrase is asked: from then on there is no password.</param>
    public RecoverForm(Func<string, string?, Task> recover, Icon icon, bool remove = false) : base(remove ? "KeyKnock: no password" : "KeyKnock: new owner password", icon, remove ? 340 : 430)
    {
        if (remove) { AskPhrase(recover); return; }
        var y = Page("A new owner password");
        y = Line("Type the five words of your recovery phrase and choose a new password. Your secrets stay as they are.", y, 46);
        TextBox phrase = new(), password = Hidden(), again = Hidden();
        y = Row("Recovery phrase", phrase, y + 6);
        phrase.Font = new Font("Consolas", 11);
        y = Row("New owner password", password, y);
        y = Row("Once more", again, y);
        y = Hint(Setup.PasswordHint, y, 42);
        Hint(NoPasswordHint, y, 40);
        AcceptButton = BottomButton("Set the new password", 0, 200, async () =>
        {
            if (PasswordProblem(password, again) is { } problem) { Say(problem); return; }
            var (words, text) = (phrase.Text, Chosen(password));
            await Work("Working...", () => recover(words, text), () =>
            {
                phrase.Text = password.Text = again.Text = "";
                MessageBox.Show(this, text == null ? Removed : "Done. The new owner password works now. The recovery phrase stays the same: keep it.", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 212, 110, Close);
        ActiveControl = phrase;
    }

    const string Removed = "Done. There is no password any more. Keep the recovery phrase: only it brings everything back.";

    void AskPhrase(Func<string, string?, Task> recover)
    {
        var y = Page("Work without a password");
        y = Line("KeyKnock opens by itself after you log in to Windows, and its menu opens the OpenBao page without a login. " +
                 "You only keep the recovery phrase, for the backups and for a new computer.", y, 46);
        y = Hint("Whoever copies the files of this computer then has to guess only your Windows password. It should be long and random, not only a PIN.", y + 4, 42);
        var phrase = new TextBox { Font = new Font("Consolas", 11) };
        Row("Recovery phrase", phrase, y + 8);
        AcceptButton = BottomButton("Remove the password", 0, 200, async () =>
        {
            var words = phrase.Text;
            await Work("Working...", () => recover(words, null), () => { phrase.Text = ""; MessageBox.Show(this, Removed, "KeyKnock"); Close(); });
        });
        CancelButton = BottomButton("Cancel", 212, 110, Close);
        ActiveControl = phrase;
    }
}
