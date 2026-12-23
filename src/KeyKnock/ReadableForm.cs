namespace KeyKnock.Tray;

/// <summary>Switches on the copies that open without KeyKnock.</summary>
sealed class ReadableForm : PagedForm
{
    public ReadableForm(KeyKnockHost host, Icon icon) : base("KeyKnock: readable copy", icon, 340)
    {
        var y = Page("A copy that opens without KeyKnock");
        y = Line("Next to every backup KeyKnock puts a KeePass file with all secrets. KeePassXC opens it with the same recovery phrase as the password: small letters, one space between the words.", y, 68);
        var phrase = new TextBox { Font = new Font("Consolas", 11) };
        y = Row("Recovery phrase", phrase, y + 6);
        Hint("From then on KeyKnock keeps the phrase, encrypted, to make the file every night.", y, 24);
        AcceptButton = BottomButton("Switch on", 0, 150, async () =>
        {
            var words = phrase.Text;
            await Work("Saving and checking, about half a minute...", () => host.SwitchOnReadable(words), () =>
            {
                phrase.Text = "";
                MessageBox.Show(this, "Done. The first copy is made and was opened for a check. Try it yourself once: open it with KeePassXC (keepassxc.org).", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 162, 110, Close);
        ActiveControl = phrase;
    }
}
