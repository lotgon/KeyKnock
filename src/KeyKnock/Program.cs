using System.Diagnostics;
using System.Drawing.Drawing2D;
using Microsoft.Win32;

namespace KeyKnock.Tray;

static class Program
{
    [STAThread]
    static void Main()
    {
        using var single = new Mutex(true, @"Local\KeyKnock-" + Environment.UserName, out var first);
        if (!first) return;
        ApplicationConfiguration.Initialize();
        var data = new DataFolder();
        if (!data.IsSetUp)
        {
            // The first start: the owner password, the store, the recovery key. Then the tray as usual.
            using (var setup = new SetupForm(data, TrayContext.DrawIcon())) Application.Run(setup);
            if (!data.IsSetUp) return;
        }
        Application.Run(new TrayContext(data));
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

    public TrayContext(DataFolder data)
    {
        _settings = data.LoadSettings();
        _host = new KeyKnockHost(data, _settings);
        _ = _corner.Handle; // created now, so that background threads can post to the window

        var autostart = new ToolStripMenuItem("Start with Windows") { Checked = Autostart, CheckOnClick = true };
        autostart.Click += (_, _) => Autostart = autostart.Checked;
        var menu = new ContextMenuStrip();
        menu.Items.Add("History", null, (_, _) => ShowHistory());
        menu.Items.Add("Secrets and rights (OpenBao page)", null, (_, _) => Process.Start(new ProcessStartInfo(_settings.Address + "/ui/") { UseShellExecute = true }));
        menu.Items.Add("Cancel the 1-hour permissions", null, (_, _) => _host.ForgetGrants());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(autostart);
        menu.Items.Add("Exit", null, (_, _) => Exit());
        _tray = new NotifyIcon { Icon = _icon, Text = "KeyKnock", ContextMenuStrip = menu, Visible = true };
        _tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowHistory(); };

        _host.Event += e => _corner.BeginInvoke(() => OnEvent(e));
        _host.Problem += text => _corner.BeginInvoke(() => _tray.ShowBalloonTip(10_000, "KeyKnock", text, ToolTipIcon.Warning));
        _host.Ask = e =>
        {
            var answer = new TaskCompletionSource<Answer>();
            _corner.BeginInvoke(() =>
            {
                var window = new AskForm(e, _settings.AnswerSeconds) { Icon = _icon };
                window.FormClosed += (_, _) => { answer.TrySetResult(window.Answer); window.Dispose(); };
                window.Show();
            });
            return answer.Task;
        };
        _ = Start();
    }

    async Task Start()
    {
        try { await _host.Start(); }
        catch (Exception e)
        {
            MessageBox.Show("KeyKnock could not start OpenBao:\n" + e.Message, "KeyKnock", MessageBoxButtons.OK, MessageBoxIcon.Error);
            await Close();
        }
    }

    void OnEvent(AccessEvent e)
    {
        // The question has its own window, and "allowed" is followed by the read itself.
        if (e.Kind is not (AccessKind.Ask or AccessKind.Allowed or AccessKind.AllowedByGrant)) _corner.Add(e);
        if (_historyWindow is { IsDisposed: false }) _historyWindow.Reload();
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
        if (MessageBox.Show(text, "KeyKnock", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes) _ = Close();
    }

    async Task Close()
    {
        _tray.Visible = false;
        await _host.DisposeAsync();
        ExitThread();
    }

    static bool Autostart
    {
        get { using var key = Registry.CurrentUser.OpenSubKey(RunKey); return key?.GetValue("KeyKnock") != null; }
        set
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            if (value) key.SetValue("KeyKnock", $"\"{Environment.ProcessPath}\"");
            else key.DeleteValue("KeyKnock", false);
        }
    }

    internal static Icon DrawIcon()
    {
        using var image = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(image))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using var back = new SolidBrush(Color.FromArgb(28, 110, 190));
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
