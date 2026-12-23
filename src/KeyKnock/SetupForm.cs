using System.Diagnostics;

namespace KeyKnock.Tray;

/// <summary>The first start: the owner password, the recovery phrase, then the store. Does the same as "kk setup".</summary>
sealed class SetupForm : PagedForm
{
    readonly DataFolder _data;
    readonly Settings _settings;
    readonly TextBox _password = Hidden(), _again = Hidden();
    readonly string _phrase = Phrase.New();

    /// <summary>What opens the new store; null when there is none.</summary>
    public StoreKey? Key { get; private set; }

    public SetupForm(DataFolder data, Icon icon) : base("KeyKnock: first setup", icon, 500)
    {
        _data = data;
        _settings = data.LoadSettings();
        try { _settings.BaoPath = Setup.FindBao(_settings.BaoPath); } catch (FileNotFoundException) { _settings.BaoPath = ""; }
        Log.Info($"Setup window: bao.exe {(_settings.BaoPath.Length > 0 ? _settings.BaoPath : "not found")}");
        ShowPasswordPage();
    }

    void ShowPasswordPage()
    {
        var y = Page("Welcome to KeyKnock");
        y = Line("KeyKnock keeps your secrets in OpenBao on this computer and shows you every read. " +
                 "First choose the owner password, or none.", y, 46);
        y = Hint("KeyKnock asks for it once after every start of the computer, and it opens the OpenBao page, where you can see the values.", y + 4, 42);
        y = Row("Owner password", _password, y + 6);
        y = Row("Once more", _again, y);
        y = Hint(Setup.PasswordHint, y, 42);
        y = Hint(NoPasswordHint, y, 40);

        y = Hint($"Data folder:  {_data.Root}", y + 6, 22);
        if (_settings.BaoPath.Length > 0) Hint($"OpenBao:  {_settings.BaoPath}", y, 22);
        else
        {
            y = Line("bao.exe was not found. Download OpenBao for Windows, check its signature, and choose bao.exe:", y, 22, Small, Color.Firebrick);
            var choose = new Button { Text = "Choose bao.exe...", Location = new Point(24, y), Size = new Size(170, 32) };
            choose.Click += (_, _) => ChooseBao();
            var page = new LinkLabel { Text = "OpenBao releases", Location = new Point(210, y + 6), AutoSize = true };
            page.LinkClicked += (_, _) => Process.Start(new ProcessStartInfo(Setup.DownloadPage) { UseShellExecute = true });
            Controls.Add(choose);
            Controls.Add(page);
        }

        AcceptButton = BottomButton("Next", 0, 150, () =>
        {
            if (_settings.BaoPath.Length == 0) Say("Choose bao.exe first.");
            else if (PasswordProblem(_password, _again) is { } problem) Say(problem);
            else AskToWriteDown(_phrase, ("Create the store", "Then KeyKnock creates your store. This takes some seconds."), ShowPasswordPage, async () => await Create());
        });
        CancelButton = BottomButton("Cancel", 162, 110, Close);
        BottomButton("Restore from a backup...", PageWidth - 48 - 220, 220, Restore);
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
        if (_settings.BaoPath.Length == 0) { Say("Choose bao.exe first."); return; }
        using var window = new RestoreForm(_data, _settings.BaoPath, Icon!);
        window.ShowDialog(this);
        if (window.Key == null) return;
        Key = window.Key;
        Close();
    }

    async Task Create()
    {
        Log.Info("Setup window: creating the store");
        var password = Chosen(_password);
        StoreKey? key = null;
        await Work("Creating the store...", async () => key = await Setup.Run(_data, _settings, password, _phrase), () =>
        {
            Log.Info("Setup window: the store is created");
            Key = key;
            _password.Text = _again.Text = "";
            ShowLastPage();
        });
    }

    void ShowLastPage()
    {
        var y = Page("The store is ready");
        y = Line("KeyKnock lives as a key icon near the clock. Windows may hide new icons: in Settings, under " +
                 "\"Other system tray icons\", switch KeyKnock on.", y, 46);
        var icons = new Button { Text = "Open these Settings", Location = new Point(24, y + 6), Size = new Size(200, 32) };
        icons.Click += (_, _) => OpenTaskbarSettings();
        Controls.Add(icons);
        Line("Next, choose \"Settings...\" in the menu of the icon and switch on the backups: without a backup the phrase can not help when this computer is lost.", y + 56, 46);
        AcceptButton = BottomButton("Start KeyKnock", 0, 200, Close);
    }

    internal static void OpenTaskbarSettings()
    {
        try { Process.Start(new ProcessStartInfo("ms-settings:taskbar") { UseShellExecute = true }); }
        catch (Exception x) { Log.Error("Could not open the taskbar settings", x); }
    }
}
