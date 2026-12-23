using System.Runtime.InteropServices;

namespace KeyKnock.Tray;

/// <summary>Texts of the windows.</summary>
static class T
{
    public static string Kind(AccessEvent e) => e.Kind switch
    {
        AccessKind.Read => "read",
        AccessKind.NotFound => "asked for a missing secret",
        AccessKind.Ask => "asks permission",
        AccessKind.AskChange => "asks to change",
        AccessKind.Allowed => e.Always ? "allowed from now on" : e.Until is { } u ? $"allowed until {u:HH:mm}" : "allowed once",
        AccessKind.TakenBack => "permission taken back",
        AccessKind.AllowedByGrant => $"allowed earlier, until {e.Until:HH:mm}",
        AccessKind.Denied => "DENIED",
        AccessKind.NoAnswer => "no answer, not allowed",
        AccessKind.Refused => "REFUSED, no rights",
        AccessKind.Write => "changed",
        AccessKind.Delete => "deleted",
        AccessKind.LoginFailed => e.Who == KeyKnockHost.RecoveryPhrase ? "wrong recovery phrase" : "wrong password at login",
        AccessKind.Backup => "backup made",
        AccessKind.BackupFailed => "BACKUP FAILED",
        _ => "changed the settings",
    };

    /// <summary>The file name of the program KeyKnock sees. A name the program gave itself is never shown as if it were that.</summary>
    public static string AppName(AccessEvent e) => e.App.Length > 0 ? AppName(e.App) : "unknown program";
    public static string AppName(string app) => Path.IsPathFullyQualified(app) ? Path.GetFileName(app) : app.IndexOf(" (signed by ") is > 0 and var i ? app[..i] : app;

    /// <summary>For a narrow column: the file name first, then where it lies.</summary>
    public static string AppInList(string app) => Path.IsPathFullyQualified(app) ? $"{Path.GetFileName(app)} ({Path.GetDirectoryName(app)})" : app;

    /// <summary>The text of <see cref="WhoAsks"/> as high as it needs to be.</summary>
    public static Label WhoLabel(Form form, AccessEvent e, int y, int width)
    {
        var scale = form.DeviceDpi / 96f; // the form scales positions later, the measured text has its size already; a label may break a path one line earlier
        var text = WhoAsks(e);
        var size = TextRenderer.MeasureText(text, form.Font, new Size((int)(width * scale) - 8, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
        return new Label { Text = text, Location = new Point(20, y), Size = new Size(width, (int)(size.Height / scale) + 24), UseMnemonic = false };
    }

    /// <summary>What KeyKnock knows about the program that asks, and apart from that what the program says.</summary>
    public static string WhoAsks(AccessEvent e) =>
        (e.App.Length == 0 ? "Program: unknown" : "Program: " + e.App)
        + (e.Chain.Length > 0 ? "\nStarted: " + e.Chain : "")
        + "\nAccount: " + e.Who
        + (e.Program.Length > 0 || e.Folder.Length > 0 ? "\nIt says: " + string.Join(", ", new[] { e.Program.Length > 0 ? "for " + e.Program : "", e.Folder.Length > 0 ? "in " + e.Folder : "" }.Where(t => t.Length > 0)) : "")
        + (e.Why.Length > 0 ? "\nIt says why: " + e.Why : "\nIt gives no reason.");

    /// <summary>The last part of the working folder: with one shared account it tells the projects apart.</summary>
    public static string FolderName(AccessEvent e) => e.Folder.Length == 0 ? "" : Path.GetFileName(e.Folder.TrimEnd('\\', '/')) is { Length: > 0 } n ? n : e.Folder;

    public static Color Color(AccessKind kind) => kind switch
    {
        AccessKind.Read or AccessKind.Allowed or AccessKind.AllowedByGrant or AccessKind.Backup => System.Drawing.Color.FromArgb(140, 200, 140),
        AccessKind.Ask or AccessKind.AskChange or AccessKind.Write or AccessKind.Delete or AccessKind.Admin or AccessKind.TakenBack or AccessKind.NotFound => System.Drawing.Color.FromArgb(240, 190, 90),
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
        Opacity = 0.75; // semi-transparent, like a chat notification (owner's wish)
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
        var same = _rows.FindIndex(r => r.Event.Kind == e.Kind && r.Event.Who == e.Who && r.Event.App == e.App && r.Event.Secret == e.Secret);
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
            // lines of KeyKnock itself, such as a backup, have no program
            var who = $"{(item.App.Length > 0 || item.Program.Length > 0 ? T.AppName(item) : item.Who)} {T.Kind(item)}" + (count > 1 ? $", {count} times" : "")
                + (T.FolderName(item) is { Length: > 0 } folder ? $"  ·  {folder}" : "");
            const TextFormatFlags flags = TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
            TextRenderer.DrawText(e.Graphics, title, _bold, new Rectangle(X(14), X(y), X(440), X(24)), Color.White, flags);
            TextRenderer.DrawText(e.Graphics, who, _normal, new Rectangle(X(14), X(y + 24), X(370), X(22)), T.Color(item.Kind), flags);
            TextRenderer.DrawText(e.Graphics, item.Time.ToString("HH:mm:ss"), _normal, new Rectangle(X(386), X(y + 24), X(70), X(22)), Color.FromArgb(165, 170, 178), flags | TextFormatFlags.Right);
            y += 54;
        }
    }

    [DllImport("user32.dll")] static extern bool ShowWindow(nint window, int command);
}

/// <summary>Asks the owner whether a program may read. Closing the window or waiting too long gives nothing.</summary>
sealed class AskForm : Form
{
    public Answer Answer { get; private set; } = Answer.NoAnswer;

    readonly Font _title = new("Segoe UI Semibold", 13), _small = new("Segoe UI", 9);

    public AskForm(ReadQuestion question, int seconds)
    {
        var (e, records) = (question.Event, question.Records);
        const int width = 640, inside = width - 40;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = $"KeyKnock: {T.AppName(e)} asks for {(records.Count == 1 ? "a secret" : $"{records.Count} secrets")}";
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;

        Controls.Add(new Label { Text = records.Count == 1 ? records[0] : $"{records.Count} records", Font = _title, Location = new Point(20, 16), Size = new Size(inside, 30), AutoEllipsis = true, UseMnemonic = false });
        var y = 50;
        if (records.Count > 1)
        {
            // every name is reachable: the list scrolls when it is long
            var list = new ListBox { Location = new Point(20, y), IntegralHeight = false, Size = new Size(inside, Math.Min(records.Count, 6) * 19 + 6), SelectionMode = SelectionMode.None, TabStop = false };
            list.Items.AddRange([.. records]);
            Controls.Add(list);
            y += list.Height + 10;
        }
        var who = T.WhoLabel(this, e, y, inside);
        Controls.Add(who);
        y += who.Height;
        if (e.GoBetween && e.App.Length > 0)
        {
            Controls.Add(new Label
            {
                Text = $"KeyKnock can not see which program is behind {T.AppName(e)}. A permission holds for everything that is started through it.",
                Location = new Point(20, y), Size = new Size(inside, 42), ForeColor = Color.Firebrick, UseMnemonic = false,
            });
            y += 46;
        }

        var these = records.Count == 1 ? "this record" : "these records";
        var companies = records.Select(KeyKnockHost.Company).Distinct().ToList();
        var known = e.App.Length > 0; // nobody else could be told apart from an unknown program
        var choices = new List<(string, Answer)> { ("Deny", Answer.Deny), ("Allow once", Answer.Once) };
        if (known) choices.Add(($"Allow {these} for 1 hour", Answer.SecretForAnHour));
        if (known && question.EveryTime && companies.Count == 1 && companies[0].EndsWith('*')) choices.Add(($"Allow all of {companies[0]} for 1 hour", Answer.CompanyForAnHour));
        if (!question.EveryTime && question.MayRemember) choices.Add(($"Always allow {these}", Answer.Always));
        Button? deny = null;
        for (var i = 0; i < choices.Count; i++)
        {
            var b = Button(choices[i].Item1, choices[i].Item2, 20 + i % 2 * 310, y + i / 2 * 50, 290);
            deny ??= b;
        }
        y += (choices.Count + 1) / 2 * 50 + 4;

        Controls.Add(new Label
        {
            Text = (!known ? "KeyKnock does not know which program this is, so it can be allowed only once."
                : question.EveryTime ? $"Your rule asks about {these} every time. \"For 1 hour\" is for {T.AppName(e)} only and ends when KeyKnock is closed."
                : $"A permission is for {T.AppName(e)} only. Take it back in Settings > Permissions; what was read stays known to the program. "
                  + "A program of your Windows account can pretend to be another one.")
                + $" No answer in {seconds} s means no.",
            Location = new Point(20, y), Size = new Size(inside, 54), ForeColor = SystemColors.GrayText, Font = _small, UseMnemonic = false,
        });
        ClientSize = new Size(width, y + 62);

        // Deny has the focus, so a stray Enter or Space never allows.
        CancelButton = deny;
        var timer = new System.Windows.Forms.Timer { Interval = seconds * 1000 };
        timer.Tick += (_, _) => Close();
        var settled = default(CancellationTokenRegistration);
        FormClosed += (_, _) => { timer.Dispose(); settled.Dispose(); };
        Shown += (_, _) =>
        {
            timer.Start();
            SetForegroundWindow(Handle);
            ActiveControl = deny;
            settled = question.Settled.Register(() => { try { BeginInvoke(Close); } catch (InvalidOperationException) { } }); // closed already
        };
    }

    Button Button(string text, Answer answer, int x, int y, int width)
    {
        var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(width, 40), UseMnemonic = false };
        b.Click += (_, _) => { Answer = answer; Close(); };
        Controls.Add(b);
        return b;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _title.Dispose(); _small.Dispose(); }
        base.Dispose(disposing);
    }

    [DllImport("user32.dll")] static extern bool SetForegroundWindow(nint window);
}

/// <summary>Who asked for what and when. No values.</summary>
sealed class HistoryForm : Form
{
    readonly History _history;
    readonly ListView _list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
    readonly TextBox _filter = new() { Dock = DockStyle.Top, PlaceholderText = "Filter: program, record, account, folder..." };
    List<AccessEvent> _events = [];

    public HistoryForm(History history, Icon icon)
    {
        _history = history;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "KeyKnock: history";
        Icon = icon;
        Font = new Font("Segoe UI", 9.5f);
        ClientSize = new Size(1420, 600);
        StartPosition = FormStartPosition.CenterScreen;
        foreach (var (name, width) in new[] { ("Time", 140), ("Account", 90), ("What", 180), ("Record", 220), ("Program", 200), ("Started", 200), ("It says", 90), ("Folder it says", 160), ("Why it says", 260) })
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
            string[] cells = [e.Time.ToString("yyyy-MM-dd HH:mm:ss"), e.Who, T.Kind(e), e.Secret, T.AppInList(e.App), e.Chain, e.Program, e.Folder, e.Why];
            if (!words.All(w => cells.Any(c => c.Contains(w, StringComparison.CurrentCultureIgnoreCase)))) continue;
            _list.Items.Add(new ListViewItem(cells) { ForeColor = e.Kind is AccessKind.Denied or AccessKind.Refused or AccessKind.LoginFailed or AccessKind.NoAnswer or AccessKind.BackupFailed ? Color.Firebrick : SystemColors.WindowText });
        }
        _list.EndUpdate();
    }
}
