namespace KeyKnock.Tray;

/// <summary>The owner forgot the owner password: the recovery key sets a new one.</summary>
sealed class RecoverForm : Form
{
    const int PageWidth = 640;
    readonly KeyKnockHost _host;
    readonly Font _mono = new("Consolas", 11), _small = new("Segoe UI", 9);
    readonly TextBox _key = new(), _password = new() { UseSystemPasswordChar = true }, _again = new() { UseSystemPasswordChar = true };
    readonly Label _problem = new() { ForeColor = Color.Firebrick, UseMnemonic = false };
    readonly Button _set = new() { Text = "Set the new password" };
    bool _working;

    public RecoverForm(KeyKnockHost host, Icon icon)
    {
        _host = host;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "KeyKnock: new owner password";
        Icon = icon;
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(PageWidth, 356);
        Controls.Add(new Label
        {
            Text = "Forgot the owner password? Type the recovery key that KeyKnock showed once at the first setup, and choose a new password.",
            Location = new Point(24, 18), Size = new Size(PageWidth - 48, 50), UseMnemonic = false,
        });
        Row("Recovery key", _key, 78);
        _key.Font = _mono;
        Row("New owner password", _password, 118);
        Row("Once more", _again, 158);
        Controls.Add(new Label
        {
            Text = $"At least {Setup.MinOwnerPassword} characters. Your secrets stay as they are. OpenBao restarts twice, so for a few seconds programs get no secrets.",
            Location = new Point(24, 196), Size = new Size(PageWidth - 48, 42), Font = _small, ForeColor = SystemColors.GrayText, UseMnemonic = false,
        });
        _problem.SetBounds(24, 242, PageWidth - 48, 48);
        _set.SetBounds(PageWidth - 24 - 200, 300, 200, 36);
        _set.Click += async (_, _) => await SetPassword();
        var cancel = new Button { Text = "Cancel" };
        cancel.SetBounds(PageWidth - 24 - 200 - 12 - 110, 300, 110, 36);
        cancel.Click += (_, _) => Close();
        Controls.AddRange([_problem, _set, cancel]);
        AcceptButton = _set;
        CancelButton = cancel;
        ActiveControl = _key;
        // the result must be seen
        FormClosing += (_, e) => e.Cancel = _working && e.CloseReason == CloseReason.UserClosing;
    }

    void Row(string text, TextBox box, int y)
    {
        Controls.Add(new Label { Text = text, Location = new Point(24, y + 4), Size = new Size(170, 26) });
        box.SetBounds(200, y, PageWidth - 224, 28);
        Controls.Add(box);
    }

    async Task SetPassword()
    {
        _problem.Text = "";
        if (_password.Text != _again.Text) { _problem.Text = "The two passwords differ."; return; }
        Busy(true);
        try
        {
            var done = await _host.RecoverOwner(_key.Text, _password.Text);
            if (IsDisposed) return;
            if (!done) { _problem.Text = "This is not the recovery key of this store. Nothing was changed."; return; }
            _key.Text = _password.Text = _again.Text = "";
            MessageBox.Show(this, "Done. The new owner password works now. The recovery key stays the same: keep it.", "KeyKnock");
            _working = false;
            Close();
        }
        catch (ArgumentException x) { _problem.Text = x.Message; }
        catch (OperationCanceledException) when (IsDisposed) { } // KeyKnock is being closed
        catch (Exception x)
        {
            Log.Error("The new owner password was not set", x);
            _problem.Text = $"It failed: {x.Message}\nDetails are in {Log.File}";
        }
        finally { if (!IsDisposed) Busy(false); }
    }

    void Busy(bool working)
    {
        _working = UseWaitCursor = working;
        _set.Enabled = _key.Enabled = _password.Enabled = _again.Enabled = !working;
        _set.Text = working ? "Working..." : "Set the new password";
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _mono.Dispose(); _small.Dispose(); }
        base.Dispose(disposing);
    }
}
