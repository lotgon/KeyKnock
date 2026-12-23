namespace KeyKnock.Tray;

/// <summary>The recovery phrase removes an owner password that is forgotten, or that was changed on the OpenBao page.</summary>
sealed class RecoverForm : PagedForm
{
    public RecoverForm(Func<string, Task> remove, Icon icon) : base("KeyKnock: no password", icon, 340)
    {
        var y = Page("Work without a password");
        y = Line("Type the five words of your recovery phrase. Your secrets stay as they are. KeyKnock then opens by itself after you log in to Windows, " +
                 "and its menu opens the OpenBao page without a login.", y, 46);
        y = Hint(WindowsPasswordHint, y + 4, 42);
        var phrase = new TextBox { Font = new Font("Consolas", 11) };
        Row("Recovery phrase", phrase, y + 8);
        AcceptButton = BottomButton("Remove the password", 0, 200, async () =>
        {
            var words = phrase.Text;
            await Work("Working...", () => remove(words), () =>
            {
                phrase.Text = "";
                MessageBox.Show(this, "Done. There is no password any more. Keep the recovery phrase: only it brings everything back.", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 212, 110, Close);
        ActiveControl = phrase;
    }
}
