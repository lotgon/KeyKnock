namespace KeyKnock.Tray;

/// <summary>
/// A store made by an older KeyKnock: its rights are changed once with the owner password. After that,
/// changes are allowed with a click.
/// </summary>
sealed class UpdateForm : Form
{
    readonly KeyKnockHost _host;
    readonly TextBox _password = new() { UseSystemPasswordChar = true };
    readonly Label _problem = new() { ForeColor = Color.Firebrick, UseMnemonic = false };
    readonly Button _update = new() { Text = "Update the store" };

    public UpdateForm(KeyKnockHost host, Icon icon)
    {
        _host = host;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "KeyKnock: finish the update";
        Icon = icon;
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(600, 260);
        Controls.Add(new Label
        {
            Text = "From now on you allow changes with a click instead of the owner password.\n\n" +
                   "Your store was made before that, so KeyKnock needs the owner password one last time. " +
                   "Until then programs get their secrets as usual, but nothing can be changed.",
            Location = new Point(24, 18), Size = new Size(552, 104),
        });
        Controls.Add(new Label { Text = "Owner password", Location = new Point(24, 134), Size = new Size(140, 26) });
        _password.SetBounds(170, 130, 406, 28);
        _problem.SetBounds(24, 166, 552, 24);
        _update.SetBounds(376, 204, 200, 36);
        var later = new Button { Text = "Later", DialogResult = DialogResult.Cancel };
        later.SetBounds(254, 204, 110, 36);
        later.Click += (_, _) => Close();
        Controls.AddRange([_password, _problem, _update, later]);
        _update.Click += async (_, _) => await Finish();
        AcceptButton = _update;
        CancelButton = later;
        ActiveControl = _password;
    }

    async Task Finish()
    {
        _problem.Text = "";
        _update.Enabled = false;
        try
        {
            await _host.FinishUpdate(_password.Text);
            _password.Text = "";
            MessageBox.Show(this, "Done. Changes are now allowed with a click.", "KeyKnock");
            Close();
        }
        catch (BaoException x) when (x.Status == 400) { _problem.Text = "Wrong owner password. Forgot it? See the menu of the KeyKnock icon."; }
        catch (Exception x) { Log.Error("The update of the store failed", x); _problem.Text = "The update failed: " + x.Message; }
        finally { _update.Enabled = true; }
    }
}
