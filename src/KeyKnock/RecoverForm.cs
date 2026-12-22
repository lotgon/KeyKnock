namespace KeyKnock.Tray;

/// <summary>The owner forgot the owner password: the recovery phrase sets a new one.</summary>
sealed class RecoverForm : PagedForm
{
    /// <param name="recover">Gets the phrase and the new password.</param>
    public RecoverForm(Func<string, string, Task> recover, Icon icon) : base("KeyKnock: new owner password", icon, 390)
    {
        var y = Page("Forgot the owner password?");
        y = Line("Type the five words of your recovery phrase and choose a new password. Your secrets stay as they are.", y, 46);
        TextBox phrase = new(), password = Hidden(), again = Hidden();
        y = Row("Recovery phrase", phrase, y + 6);
        phrase.Font = new Font("Consolas", 11);
        y = Row("New owner password", password, y);
        y = Row("Once more", again, y);
        Hint(Setup.PasswordHint, y, 42);
        AcceptButton = BottomButton("Set the new password", 0, 200, async () =>
        {
            if (PasswordProblem(password, again) is { } problem) { Say(problem); return; }
            var (words, text) = (phrase.Text, password.Text);
            await Work("Working...", () => recover(words, text), () =>
            {
                phrase.Text = password.Text = again.Text = "";
                MessageBox.Show(this, "Done. The new owner password works now. The recovery phrase stays the same: keep it.", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 212, 110, Close);
        ActiveControl = phrase;
    }
}
