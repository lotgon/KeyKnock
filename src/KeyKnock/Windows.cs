using System.Globalization;
using System.Runtime.InteropServices;

namespace KeyKnock.Tray;

/// <summary>Texts of the windows, English or Russian.</summary>
static class T
{
    public static bool Russian = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ru";

    public static string S(string english, string russian) => Russian ? russian : english;

    public static string Kind(AccessEvent e) => e.Kind switch
    {
        AccessKind.Read => S("read", "прочитал"),
        AccessKind.NotFound => S("asked for a missing secret", "запросил несуществующий"),
        AccessKind.Ask => S("asks permission", "просит разрешение"),
        AccessKind.Allowed => e.Until is { } u ? S($"allowed until {u:HH:mm}", $"разрешено до {u:HH:mm}") : S("allowed once", "разрешено один раз"),
        AccessKind.AllowedByGrant => S($"allowed earlier, until {e.Until:HH:mm}", $"разрешено ранее, до {e.Until:HH:mm}"),
        AccessKind.Denied => S("DENIED", "ЗАПРЕЩЕНО"),
        AccessKind.NoAnswer => S("no answer, not given", "нет ответа, не выдано"),
        AccessKind.Refused => S("REFUSED, no rights", "ОТКАЗАНО, нет прав"),
        AccessKind.Write => S("changed", "изменил"),
        AccessKind.Delete => S("deleted", "удалил"),
        AccessKind.LoginFailed => S("wrong password at login", "неверный пароль при входе"),
        _ => S("changed the settings", "изменил настройки"),
    };

    public static Color Color(AccessKind kind) => kind switch
    {
        AccessKind.Read or AccessKind.Allowed or AccessKind.AllowedByGrant => System.Drawing.Color.FromArgb(140, 200, 140),
        AccessKind.Ask or AccessKind.Write or AccessKind.Delete or AccessKind.Admin or AccessKind.NotFound => System.Drawing.Color.FromArgb(240, 190, 90),
        _ => System.Drawing.Color.FromArgb(245, 120, 110),
    };
}

/// <summary>The small window in the corner of the screen. It never takes the keyboard focus.</summary>
sealed class CornerForm : Form
{
    sealed record Row(AccessEvent Event, int Count);

    readonly List<Row> _rows = [];
    readonly System.Windows.Forms.Timer _hide = new() { Interval = 10_000 };
    readonly Font _bold = new("Segoe UI", 10.5f, FontStyle.Bold), _normal = new("Segoe UI", 9.5f);

    public CornerForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        BackColor = Color.FromArgb(32, 34, 38);
        DoubleBuffered = true;
        _hide.Tick += (_, _) => Clear();
        Click += (_, _) => Clear();
    }

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            var p = base.CreateParams;
            p.ExStyle |= 0x08000000 /* no activate */ | 0x8 /* topmost */ | 0x80 /* tool window */;
            return p;
        }
    }

    public void Add(AccessEvent e)
    {
        var same = _rows.FindIndex(r => r.Event.Kind == e.Kind && r.Event.Who == e.Who && r.Event.Secret == e.Secret);
        if (same >= 0)
        {
            var count = _rows[same].Count + 1;
            _rows.RemoveAt(same);
            _rows.Add(new Row(e, count));
        }
        else _rows.Add(new Row(e, 1));
        if (_rows.Count > 5) _rows.RemoveAt(0);

        var scale = DeviceDpi / 96f;
        var area = Screen.PrimaryScreen!.WorkingArea;
        Size = new Size((int)(470 * scale), (int)((16 + 54 * _rows.Count) * scale));
        Location = new Point(area.Right - Width - (int)(16 * scale), area.Bottom - Height - (int)(16 * scale));
        if (!Visible) ShowWindow(Handle, 4 /* show, do not activate */);
        Invalidate();
        _hide.Stop();
        _hide.Start();
    }

    void Clear()
    {
        _hide.Stop();
        _rows.Clear();
        Hide();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var scale = DeviceDpi / 96f;
        int X(float v) => (int)(v * scale);
        var y = 10f;
        foreach (var (item, count) in _rows)
        {
            var title = item.Secret.Length > 0 ? item.Secret : item.Who;
            var who = $"{item.Who} {T.Kind(item)}" + (count > 1 ? T.S($", {count} times", $", {count} раз(а)") : "") + (item.Program.Length > 0 ? $"  ·  {item.Program}" : "");
            const TextFormatFlags flags = TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
            TextRenderer.DrawText(e.Graphics, title, _bold, new Rectangle(X(14), X(y), X(440), X(24)), Color.White, flags);
            TextRenderer.DrawText(e.Graphics, who, _normal, new Rectangle(X(14), X(y + 24), X(370), X(22)), T.Color(item.Kind), flags);
            TextRenderer.DrawText(e.Graphics, item.Time.ToString("HH:mm:ss"), _normal, new Rectangle(X(386), X(y + 24), X(70), X(22)), Color.FromArgb(165, 170, 178), flags | TextFormatFlags.Right);
            y += 54;
        }
    }

    [DllImport("user32.dll")] static extern bool ShowWindow(nint window, int command);
}

/// <summary>Asks the owner whether a secret may be read. Closing the window or waiting too long gives nothing.</summary>
sealed class AskForm : Form
{
    public Answer Answer { get; private set; } = Answer.NoAnswer;

    public AskForm(AccessEvent e, int seconds)
    {
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = T.S($"KeyKnock: {e.Who} asks for a secret", $"KeyKnock: {e.Who} просит пароль");
        Font = new Font("Segoe UI", 10);
        ClientSize = new Size(640, 292);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;

        var group = e.Secret[..(e.Secret.IndexOf('/') + 1)];
        Controls.Add(new Label { Text = e.Secret, Font = new Font("Segoe UI Semibold", 13), Location = new Point(20, 16), Size = new Size(600, 30), AutoEllipsis = true, UseMnemonic = false });
        Controls.Add(new Label
        {
            Text = T.S($"Who: {e.Who}", $"Кто: {e.Who}") + (e.Program.Length > 0 ? T.S($"     Program: {e.Program}", $"     Программа: {e.Program}") : "")
                + "\n" + (e.Why.Length > 0 ? T.S($"Why (as the program says): {e.Why}", $"Зачем (со слов программы): {e.Why}") : T.S("The program gave no reason.", "Программа не назвала причину.")),
            Location = new Point(20, 54), Size = new Size(600, 70), UseMnemonic = false,
        });

        var deny = Button(T.S("Deny", "Запретить"), Answer.Deny, 20, 136, 290);
        Button(T.S("Allow once", "Разрешить один раз"), Answer.Once, 330, 136, 290);
        Button(T.S("Allow this secret for 1 hour", "Этот пароль на 1 час"), Answer.SecretForAnHour, 20, 186, 290);
        Button(T.S($"Allow all of {group} for 1 hour", $"Всё из {group} на 1 час"), Answer.GroupForAnHour, 330, 186, 290);
        Controls.Add(new Label
        {
            Text = T.S($"\"For 1 hour\" applies to {e.Who} only and ends when KeyKnock is closed. No answer in {seconds} s means no.",
                $"«На 1 час» действует только для {e.Who} и сбрасывается при закрытии KeyKnock. Нет ответа {seconds} с = отказ."),
            Location = new Point(20, 240), Size = new Size(600, 44), ForeColor = SystemColors.GrayText, Font = new Font("Segoe UI", 9), UseMnemonic = false,
        });

        // Deny has the focus, so a stray Enter or Space never allows.
        CancelButton = deny;
        var timer = new System.Windows.Forms.Timer { Interval = seconds * 1000 };
        timer.Tick += (_, _) => Close();
        FormClosed += (_, _) => timer.Dispose();
        Shown += (_, _) => { timer.Start(); SetForegroundWindow(Handle); ActiveControl = deny; };
    }

    Button Button(string text, Answer answer, int x, int y, int width)
    {
        var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(width, 40), UseMnemonic = false };
        b.Click += (_, _) => { Answer = answer; Close(); };
        Controls.Add(b);
        return b;
    }

    [DllImport("user32.dll")] static extern bool SetForegroundWindow(nint window);
}

/// <summary>Who asked for what and when. No values.</summary>
sealed class HistoryForm : Form
{
    readonly History _history;
    readonly ListView _list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
    readonly TextBox _filter = new() { Dock = DockStyle.Top, PlaceholderText = T.S("Filter: client, secret, program...", "Фильтр: кто, пароль, программа...") };
    List<AccessEvent> _events = [];

    public HistoryForm(History history, Icon icon)
    {
        _history = history;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = T.S("KeyKnock: history", "KeyKnock: история");
        Icon = icon;
        Font = new Font("Segoe UI", 9.5f);
        ClientSize = new Size(1040, 600);
        StartPosition = FormStartPosition.CenterScreen;
        foreach (var (name, width) in new[] { (T.S("Time", "Время"), 140), (T.S("Who", "Кто"), 130), (T.S("What", "Что"), 220), (T.S("Secret", "Пароль"), 250), (T.S("Program", "Программа"), 110), (T.S("Why", "Зачем"), 400) })
            _list.Columns.Add(name, width);
        Controls.Add(_list);
        Controls.Add(_filter);
        _filter.TextChanged += (_, _) => Fill();
        Reload();
    }

    public void Reload()
    {
        _events = _history.Last(2000);
        Fill();
    }

    void Fill()
    {
        var words = _filter.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var e in _events)
        {
            string[] cells = [e.Time.ToString("yyyy-MM-dd HH:mm:ss"), e.Who, T.Kind(e), e.Secret, e.Program, e.Why];
            if (!words.All(w => cells.Any(c => c.Contains(w, StringComparison.CurrentCultureIgnoreCase)))) continue;
            _list.Items.Add(new ListViewItem(cells) { ForeColor = e.Kind is AccessKind.Denied or AccessKind.Refused or AccessKind.LoginFailed or AccessKind.NoAnswer ? Color.Firebrick : SystemColors.WindowText });
        }
        _list.EndUpdate();
    }
}
