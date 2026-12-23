namespace KeyKnock.Tray;

/// <summary>Switches on the copies that open without KeyKnock, or gives them a new password.</summary>
sealed class ReadableForm : PagedForm
{
    public ReadableForm(KeyKnockHost host, Icon icon) : base("KeyKnock: readable copy", icon, 430)
    {
        var y = Page("A copy that opens without KeyKnock");
        y = Line("Next to every backup KeyKnock puts a 7z archive with all secrets as plain text. 7-Zip opens it with the password you choose here.", y, 46);
        TextBox owner = Hidden(), password = Hidden(), again = Hidden();
        y = Row("Owner password", owner, y + 6);
        y = Row("Archive password", password, y);
        y = Row("Once more", again, y);
        Hint(ReadableCopy.PasswordHint, y, 42);
        AcceptButton = BottomButton("Switch on", 0, 150, async () =>
        {
            if (password.Text != again.Text) { Say("The two archive passwords differ."); return; }
            var (mine, archive) = (owner.Text, password.Text);
            await Work("Saving and checking, about half a minute...", () => host.SwitchOnReadable(mine, archive), () =>
            {
                owner.Text = password.Text = again.Text = "";
                MessageBox.Show(this, "Done. The first copy is made, and 7-Zip opened it for a check.", "KeyKnock");
                Close();
            });
        });
        CancelButton = BottomButton("Cancel", 162, 110, Close);
        ActiveControl = owner;
    }
}
