using System.Diagnostics;
using System.Drawing.Drawing2D;
using Microsoft.Win32;

namespace KeyKnock.Tray;

static class Program
{
    [STAThread]
    static void Main()
    {
        var data = new DataFolder();
        Log.Open(data);
        var fromVariable = Environment.GetEnvironmentVariable("KEYKNOCK_DATA") is { Length: > 0 };
        Log.Info($"KeyKnock {typeof(Program).Assembly.GetName().Version} starts: {Environment.ProcessPath}, data folder {data.Root}{(fromVariable ? " (from KEYKNOCK_DATA)" : "")}, set up: {data.IsSetUp}");

        // Whatever fails anywhere ends in the log, and the owner sees a message instead of a silent exit.
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => Failed("A window failed", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log.Error("KeyKnock crashed", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) => { Log.Error("A background task failed", e.Exception); e.SetObserved(); };

        using var single = new Mutex(true, @"Local\KeyKnock-" + Environment.UserName, out var first);
        ApplicationConfiguration.Initialize();
        if (!first)
        {
            Log.Info("Another KeyKnock already runs for this Windows user; this one exits");
            MessageBox.Show("KeyKnock is already running: its key icon is near the clock (maybe under the ^ arrow), or its window waits for the owner password.", "KeyKnock");
            return;
        }
        try
        {
            string? typed = null;
            StoreKey? key = null; // stays null for a store made before there was a phrase
            if (!data.IsSetUp)
            {
                // The first start: the phrase, the store. Then the tray as usual.
                Log.Info("No store yet: showing the setup window");
                using (var setup = new SetupForm(data, TrayContext.DrawIcon())) { Application.Run(setup); key = setup.Key; }
                if (key == null) { Log.Info("The setup window was closed without a store"); return; }
            }
            else if (StoreLocks.Exist(data))
            {
                key = StoreLocks.OpenSaved(data);
                if (key == null)
                {
                    Log.Info("Waiting for the owner password");
                    using var unlock = new UnlockForm(data, TrayContext.DrawIcon());
                    Application.Run(unlock);
                    (key, typed) = (unlock.Key, unlock.Typed);
                }
                if (key == null) { Log.Info("The password window was closed"); return; }
            }
            Application.Run(new TrayContext(data, key, typed, fromVariable));
        }
        catch (Exception x) { Failed("KeyKnock stopped", x); }
        Log.Info("KeyKnock exits");
    }

    static void Failed(string what, Exception x)
    {
        Log.Error(what, x);
        MessageBox.Show($"{what}: {x.Message}\n\nDetails are in {Log.File}", "KeyKnock", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}

/// <summary>The icon near the clock. While it runs, OpenBao runs; when it exits, no secret is given out.</summary>
sealed class TrayContext : ApplicationContext
{
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    readonly Settings _settings;
    readonly KeyKnockHost _host;
    readonly CornerForm _corner = new();
    readonly Icon _icon = DrawIcon();
    readonly NotifyIcon _tray;
    HistoryForm? _historyWindow;
    SettingsForm? _settingsWindow;
    readonly Icon _warning = DrawIcon(Color.FromArgb(205, 120, 20));

    public TrayContext(DataFolder data, StoreKey? key, string? ownerPassword, bool dataFromVariable)
    {
        _settings = data.LoadSettings();
        _host = new KeyKnockHost(data, _settings, key);
        _ = _corner.Handle; // created now, so that background threads can post to the window

        var menu = new ContextMenuStrip();
        menu.Items.Add("History", null, (_, _) => ShowHistory());
        menu.Items.Add("Secrets and rights (OpenBao page)", null, async (_, _) => await OpenPage());
        menu.Items.Add("Permissions...", null, (_, _) => ShowSettings().ShowPermissions());
        menu.Items.Add("Settings...", null, (_, _) => ShowSettings());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => Exit());
        _tray = new NotifyIcon { Icon = _icon, Text = "KeyKnock", ContextMenuStrip = menu, Visible = true };
        _tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowHistory(); };

        _host.Event += e => _corner.BeginInvoke(() => OnEvent(e));
        _host.Problem += text => _corner.BeginInvoke(() => _tray.ShowBalloonTip(10_000, "KeyKnock", text, ToolTipIcon.Warning));
        _host.BackupChanged += () => _corner.BeginInvoke(ShowBackupState);
        ShowBackupState();
        _host.Ask = question =>
        {
            var answer = new TaskCompletionSource<Answer>();
            _corner.BeginInvoke(() =>
            {
                var window = new AskForm(question, _settings.AnswerSeconds) { Icon = _icon };
                window.FormClosed += (_, _) => { answer.TrySetResult(window.Answer); window.Dispose(); };
                window.Show();
            });
            return answer.Task;
        };
        _host.AskChange = question =>
        {
            var answer = new TaskCompletionSource<bool?>();
            _corner.BeginInvoke(() =>
            {
                var window = new ChangeForm(question, _settings.AnswerSeconds) { Icon = _icon };
                window.FormClosed += (_, _) => { answer.TrySetResult(window.Allowed); window.Dispose(); };
                window.Show();
            });
            return answer.Task;
        };
        _ = Start(data, ownerPassword, dataFromVariable);
        _ = ShowIconNearClock();
    }

    /// <summary>
    /// Windows 11 puts a new tray icon under the ^ arrow (or nowhere, when the hidden icon menu is off).
    /// The first time Windows lists KeyKnock's icon, KeyKnock sets IsPromoted = 1. A running Explorer does not
    /// read the value again (checked on Windows 11: the icon stayed hidden), so this helps only after Explorer
    /// restarts; the sure way is the Settings page the setup window links to. If the owner hides the icon
    /// later, Windows writes 0 and KeyKnock leaves that alone.
    /// </summary>
    static async Task ShowIconNearClock()
    {
        const string Icons = @"Control Panel\NotifyIconSettings";
        try
        {
            // Explorer writes the entry of a new icon a moment after the icon appears
            for (var i = 0; i < 30; i++)
            {
                using var all = Registry.CurrentUser.OpenSubKey(Icons);
                if (all == null) return; // Windows 10: no such list, icons are set in the taskbar settings
                foreach (var name in all.GetSubKeyNames())
                {
                    using var icon = all.OpenSubKey(name, writable: true);
                    if (!string.Equals(icon?.GetValue("ExecutablePath") as string, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) continue;
                    if (icon!.GetValue("IsPromoted") == null)
                    {
                        icon.SetValue("IsPromoted", 1, RegistryValueKind.DWord);
                        Log.Info("Set IsPromoted for the icon; Windows applies it after Explorer restarts. Settings > Taskbar > Other system tray icons shows it now");
                    }
                    return;
                }
                await Task.Delay(1000);
            }
            Log.Warn("Windows did not list the KeyKnock icon in 30 seconds; it may be under the ^ arrow near the clock");
        }
        catch (Exception x) { Log.Error("Could not ask Windows to show the icon next to the clock", x); }
    }

    /// <param name="ownerPassword">Typed at the start for the last time.</param>
    async Task Start(DataFolder data, string? ownerPassword, bool dataFromVariable)
    {
        try
        {
            await _host.Start();
            Log.Info("KeyKnock is running");
            if (ownerPassword != null)
                try { await _host.DropPassword(ownerPassword); }
                catch (Exception x) { Log.Error("The owner password stays for now, the next start asks again", x); }
            if (_host.NeedsUpdate || !_host.HasPhrase) ShowSettings().MakePhrase();
            else if (_host.Backup == null) _tray.ShowBalloonTip(10_000, "KeyKnock", "Backups are off. Switch them on in \"Settings\" in the menu of this icon.", ToolTipIcon.Warning);
            // a store other than the usual one, chosen by a variable of the terminal it was started from
            if (dataFromVariable)
                _tray.ShowBalloonTip(10_000, "KeyKnock", $"Uses the data folder from KEYKNOCK_DATA:\n{data.Root}", ToolTipIcon.Info);
        }
        catch (Exception e)
        {
            Log.Error("Could not start OpenBao", e);
            MessageBox.Show($"KeyKnock could not start OpenBao:\n{e.Message}\n\nDetails are in {Log.File}", "KeyKnock", MessageBoxButtons.OK, MessageBoxIcon.Error);
            await Close();
        }
    }

    void OnEvent(AccessEvent e)
    {
        // The question has its own window, and "allowed" is followed by the read itself.
        if (e.Kind is not (AccessKind.Ask or AccessKind.AskChange or AccessKind.Allowed or AccessKind.AllowedByGrant or AccessKind.Backup)) _corner.Add(e);
        if (_historyWindow is { IsDisposed: false }) _historyWindow.Reload();
        if (e.Kind is AccessKind.Allowed or AccessKind.TakenBack or AccessKind.Admin && _settingsWindow is { IsDisposed: false }) _settingsWindow.PermissionsChanged();
    }

    async Task OpenPage()
    {
        try { Process.Start(new ProcessStartInfo(await _host.PageLink()) { UseShellExecute = true }); }
        catch (OtherPasswordException x)
        {
            MessageBox.Show(x.Message, "KeyKnock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            ShowSettings().RemovePassword();
        }
        catch (Exception x)
        {
            Log.Error("Could not open the OpenBao page", x);
            MessageBox.Show("The OpenBao page did not open: " + x.Message, "KeyKnock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    SettingsForm ShowSettings()
    {
        if (_settingsWindow is not { IsDisposed: false }) _settingsWindow = new SettingsForm(_host, _icon);
        _settingsWindow.Show();
        _settingsWindow.Activate();
        return _settingsWindow;
    }

    /// <summary>The icon turns orange while the backups need the owner.</summary>
    void ShowBackupState()
    {
        var problem = _host.Backup is { } state && state.IsProblem(DateTimeOffset.Now);
        _tray.Icon = problem ? _warning : _icon;
        _tray.Text = _host.Backup is { } s ? "KeyKnock. " + s.Text(DateTimeOffset.Now) : "KeyKnock. Backups are off";
    }

    void ShowHistory()
    {
        if (_historyWindow is not { IsDisposed: false }) _historyWindow = new HistoryForm(_host.History, _icon);
        _historyWindow.Reload();
        _historyWindow.Show();
        _historyWindow.Activate();
    }

    void Exit()
    {
        var text = "While KeyKnock is closed, nobody gets any secret. Exit?";
        if (MessageBox.Show(text, "KeyKnock", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes) { Log.Info("Exit chosen in the menu"); _ = Close(); }
    }

    async Task Close()
    {
        _tray.Visible = false;
        await _host.DisposeAsync();
        ExitThread();
    }

    internal static bool Autostart
    {
        get { using var key = Registry.CurrentUser.OpenSubKey(RunKey); return key?.GetValue("KeyKnock") != null; }
        set
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            if (value) key.SetValue("KeyKnock", $"\"{Environment.ProcessPath}\"");
            else key.DeleteValue("KeyKnock", false);
            Log.Info($"Start with Windows: {(value ? "on" : "off")}");
        }
    }

    internal static Icon DrawIcon() => DrawIcon(Color.FromArgb(28, 110, 190));

    static Icon DrawIcon(Color color)
    {
        using var image = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(image))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using var back = new SolidBrush(color);
            g.FillEllipse(back, 1, 1, 30, 30);
            // a key: ring, shaft, two teeth
            using var pen = new Pen(Color.White, 3.2f);
            g.DrawEllipse(pen, 7, 11, 9, 9);
            g.DrawLine(pen, 16, 15.5f, 26, 15.5f);
            g.DrawLine(pen, 22, 15.5f, 22, 20);
            g.DrawLine(pen, 25.5f, 15.5f, 25.5f, 19);
        }
        return Icon.FromHandle(image.GetHicon());
    }
}
