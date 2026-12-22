using System.Diagnostics;

namespace KeyKnock.Tray;

/// <summary>
/// The first start: the owner chooses the owner password, KeyKnock creates the store, and the recovery key
/// is shown once. Does the same as "kk setup".
/// </summary>
sealed class SetupForm : Form
{
    const int PageWidth = 640;
    readonly DataFolder _data;
    readonly Settings _settings;
    readonly Font _title = new("Segoe UI Semibold", 13), _small = new("Segoe UI", 9);
    readonly TextBox _password = new() { UseSystemPasswordChar = true }, _again = new() { UseSystemPasswordChar = true };
    readonly Label _problem = new() { ForeColor = Color.Firebrick, UseMnemonic = false };
    readonly Button _create = new() { Text = "Create the store" };
    bool _keyShown, _keyKept;

    public SetupForm(DataFolder data, Icon icon)
    {
        _data = data;
        _settings = data.LoadSettings();
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "KeyKnock: first setup";
        Icon = icon;
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(PageWidth, 470);
        try { _settings.BaoPath = Setup.FindBao(_settings.BaoPath); } catch (FileNotFoundException) { _settings.BaoPath = ""; }
        Log.Info($"Setup window: bao.exe {(_settings.BaoPath.Length > 0 ? _settings.BaoPath : "not found")}");
        ShowPasswordPage();
        FormClosing += (_, e) =>
        {
            if (_keyShown && !_keyKept && MessageBox.Show(this, "The recovery key will not be shown again. Close anyway?", "KeyKnock",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                e.Cancel = true;
        };
    }

    int Line(string text, int y, int height, Font? font = null, Color? color = null)
    {
        Controls.Add(new Label { Text = text, Location = new Point(24, y), Size = new Size(PageWidth - 48, height), Font = font ?? Font, ForeColor = color ?? ForeColor, UseMnemonic = false });
        return y + height;
    }

    void ShowPasswordPage()
    {
        Controls.Clear();
        var y = Line("Welcome to KeyKnock", 18, 32, _title);
        y = Line("KeyKnock keeps your secrets in OpenBao on this computer and shows you every read. " +
                 "First choose the owner password.", y + 4, 46);
        y = Line("It opens the OpenBao page, where you can see the values. Everyday work does not need it: " +
                 "programs read by themselves, and changes you allow with a click. It is stored nowhere.", y + 4, 66, _small, SystemColors.GrayText);

        Controls.Add(new Label { Text = "Owner password", Location = new Point(24, y + 14), Size = new Size(170, 26) });
        _password.SetBounds(200, y + 10, PageWidth - 224, 28);
        Controls.Add(_password);
        Controls.Add(new Label { Text = "Once more", Location = new Point(24, y + 52), Size = new Size(170, 26) });
        _again.SetBounds(200, y + 48, PageWidth - 224, 28);
        Controls.Add(_again);
        y = Line($"At least {Setup.MinOwnerPassword} characters.", y + 82, 24, _small, SystemColors.GrayText);

        y = Line($"Data folder:  {_data.Root}", y + 12, 22, _small, SystemColors.GrayText);
        if (_settings.BaoPath.Length > 0) y = Line($"OpenBao:  {_settings.BaoPath}", y, 22, _small, SystemColors.GrayText);
        else
        {
            y = Line("bao.exe was not found. Download OpenBao for Windows, check its signature, and choose bao.exe:", y, 40, _small, Color.Firebrick);
            var choose = new Button { Text = "Choose bao.exe...", Location = new Point(24, y), Size = new Size(170, 32) };
            choose.Click += (_, _) => ChooseBao();
            var page = new LinkLabel { Text = "OpenBao releases", Location = new Point(210, y + 6), AutoSize = true };
            page.LinkClicked += (_, _) => Process.Start(new ProcessStartInfo(Setup.DownloadPage) { UseShellExecute = true });
            Controls.Add(choose);
            Controls.Add(page);
            y += 36;
        }

        _problem.SetBounds(24, y + 6, PageWidth - 48, 44);
        Controls.Add(_problem);
        _create.SetBounds(PageWidth - 24 - 200, ClientSize.Height - 56, 200, 36);
        _create.Click += async (_, _) => await Create();
        Controls.Add(_create);
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        cancel.SetBounds(PageWidth - 24 - 200 - 12 - 110, ClientSize.Height - 56, 110, 36);
        Controls.Add(cancel);
        var restore = new Button { Text = "Restore from a backup..." };
        restore.SetBounds(24, ClientSize.Height - 56, 220, 36);
        restore.Click += (_, _) => Restore();
        Controls.Add(restore);
        AcceptButton = _create;
        CancelButton = cancel;
        ActiveControl = _password;
    }

    void ChooseBao()
    {
        using var dialog = new OpenFileDialog { Title = "Choose bao.exe", Filter = "bao.exe|bao.exe" };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        _settings.BaoPath = dialog.FileName;
        Log.Info("Setup window: bao.exe chosen: " + dialog.FileName);
        ShowPasswordPage();
    }

    void Restore()
    {
        if (_settings.BaoPath.Length == 0) { _problem.Text = "Choose bao.exe first."; return; }
        using var window = new RestoreForm(_data, _settings.BaoPath, Icon!);
        if (window.ShowDialog(this) == DialogResult.OK) { DialogResult = DialogResult.OK; Close(); }
    }

    async Task Create()
    {
        _problem.Text = "";
        if (_settings.BaoPath.Length == 0) { _problem.Text = "Choose bao.exe first."; return; }
        if (_password.Text.Length < Setup.MinOwnerPassword) { _problem.Text = $"The owner password must have at least {Setup.MinOwnerPassword} characters."; return; }
        if (_password.Text != _again.Text) { _problem.Text = "The two passwords differ."; return; }

        _create.Enabled = _password.Enabled = _again.Enabled = false;
        _create.Text = "Creating...";
        UseWaitCursor = true;
        string recovery;
        Log.Info("Setup window: creating the store");
        try { recovery = await Setup.Run(_data, _settings, _password.Text); }
        catch (Exception x)
        {
            Log.Error("Setup window: the store was not created", x);
            _problem.Text = $"The store was not created: {x.Message}\nDetails are in {Log.File}";
            _create.Enabled = _password.Enabled = _again.Enabled = true;
            _create.Text = "Create the store";
            return;
        }
        finally { UseWaitCursor = false; }
        _password.Text = _again.Text = "";
        Log.Info("Setup window: the store is created, showing the recovery key");
        ShowKeyPage(recovery);
    }

    void ShowKeyPage(string recovery)
    {
        Controls.Clear();
        _keyShown = true;
        var y = Line("The store is ready. Now the recovery key", 18, 32, _title);
        y = Line("It is shown only now and is stored nowhere. If you forget the owner password, it sets a new one (\"Forgot the owner password\" in KeyKnock's menu).", y + 4, 46);
        var key = new TextBox
        {
            Text = recovery, ReadOnly = true, Font = new Font("Consolas", 13), TextAlign = HorizontalAlignment.Center,
            Location = new Point(24, y + 12), Size = new Size(PageWidth - 48, 32), BackColor = SystemColors.Window,
        };
        Controls.Add(key);
        y = Line("Write it down on paper or put it into a password manager, and keep it away from this computer.", y + 56, 46, _small, SystemColors.GrayText);
        var kept = new CheckBox { Text = "I have written down the recovery key", Location = new Point(24, y + 10), AutoSize = true };
        y += 50;
        y = Line("KeyKnock lives as a key icon near the clock. Windows may hide new icons: in Settings, under " +
                 "\"Other system tray icons\", switch KeyKnock on.", y + 10, 46, _small, SystemColors.GrayText);
        var icons = new Button { Text = "Open these Settings", Location = new Point(24, y + 4), Size = new Size(200, 32) };
        icons.Click += (_, _) => OpenTaskbarSettings();
        Controls.Add(icons);
        var start = new Button { Text = "Start KeyKnock", Enabled = false };
        start.SetBounds(PageWidth - 24 - 200, ClientSize.Height - 56, 200, 36);
        kept.CheckedChanged += (_, _) => start.Enabled = _keyKept = kept.Checked;
        start.Click += (_, _) => { key.Text = ""; DialogResult = DialogResult.OK; Close(); };
        Controls.Add(kept);
        Controls.Add(start);
        AcceptButton = start;
        CancelButton = null;
        ActiveControl = kept;
    }

    internal static void OpenTaskbarSettings()
    {
        try { Process.Start(new ProcessStartInfo("ms-settings:taskbar") { UseShellExecute = true }); }
        catch (Exception x) { Log.Error("Could not open the taskbar settings", x); }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _title.Dispose(); _small.Dispose(); }
        base.Dispose(disposing);
    }
}
