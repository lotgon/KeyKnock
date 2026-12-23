namespace KeyKnock.Tray;

/// <summary>A new recovery phrase. For a store made by an older KeyKnock this is also its update.</summary>
sealed class PhraseForm : PagedForm
{
    readonly KeyKnockHost _host;
    readonly TextBox _password = Hidden();
    readonly string _phrase = Phrase.New();

    public PhraseForm(KeyKnockHost host, Icon icon) : base("KeyKnock: recovery phrase", icon, 380)
    {
        _host = host;
        ShowPasswordPage();
    }

    void ShowPasswordPage()
    {
        int y;
        if (_host.HasPhrase)
        {
            y = Page("A new recovery phrase");
            y = Line("Make a new one when you lost the old one, or when somebody has seen it. Then the old one opens nothing here any more. " +
                     "Backups made until now still open with the old one only.", y, 72);
        }
        else
        {
            y = Page("One phrase for everything");
            y = Line("Your store was made by an older KeyKnock. Now five words on paper bring back a forgotten password, and the store itself from a backup.\n\n" +
                     "From then on KeyKnock asks for the owner password once after every start of the computer, so copied files are of no use without it.", y, 116);
        }
        if (!_host.HasPassword) // whoever sits here can open the OpenBao page as well
        {
            AcceptButton = BottomButton("Next", 0, 150, ShowPhrase);
            CancelButton = BottomButton("Cancel", 162, 110, Close);
            return;
        }
        Row("Owner password", _password, y + 10);
        AcceptButton = BottomButton("Next", 0, 150, async () =>
        {
            var (password, right) = (_password.Text, false);
            await Work("Checking...", async () => right = await _host.IsOwner(password), () =>
            {
                if (!right) Say("Wrong owner password.");
                else ShowPhrase();
            });
        });
        CancelButton = BottomButton(_host.HasPhrase ? "Cancel" : "Later", 162, 110, Close);
        ActiveControl = _password;
    }

    void ShowPhrase() => AskToWriteDown(_phrase, ("Use this phrase", "It replaces the recovery key or phrase you had before."), ShowPasswordPage, async () => await Use());

    async Task Use()
    {
        var password = _host.HasPassword ? _password.Text : null;
        await Work("Working...", () => _host.SetPhrase(password, _phrase), () =>
        {
            _password.Text = "";
            MessageBox.Show(this, _host.Backup == null ? "Done. Next, switch on the backups." : "Done. A backup with the new phrase follows in a minute.", "KeyKnock");
            Close();
        });
    }
}
