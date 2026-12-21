using System.Runtime.InteropServices;

namespace KeyKnock.Tray;

/// <summary>Asks the owner whether KeyKnock may change records, ask rules or clients. Closing it or waiting too long changes nothing.</summary>
sealed class ChangeForm : Form
{
    /// <summary>null: no answer.</summary>
    public bool? Allowed { get; private set; }

    readonly Font _title = new("Segoe UI Semibold", 13), _small = new("Segoe UI", 9), _strong = new("Segoe UI Semibold", 10);

    public ChangeForm(ChangeQuestion question, int seconds)
    {
        var (e, lines) = (question.Event, question.Lines);
        var weakens = lines.Any(l => l.Weakens);
        const int width = 640;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = $"KeyKnock: {e.Who} asks to change something";
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;

        Controls.Add(new Label { Text = lines.Count == 1 ? "Allow this change?" : $"Allow these {lines.Count} changes?", Font = _title, Location = new Point(20, 16), Size = new Size(width - 40, 30) });
        Controls.Add(new Label
        {
            Text = $"Who: {e.Who}" + (e.Program.Length > 0 ? $"     Program: {e.Program}" : "")
                + (e.Folder.Length > 0 ? $"\nFolder: {e.Folder}" : "")
                + "\n" + (e.Why.Length > 0 ? $"Why (as the program says): {e.Why}" : "The program gave no reason."),
            Location = new Point(20, 52), Size = new Size(width - 40, 84), UseMnemonic = false,
        });

        // every line is reachable: the list scrolls when it is long
        var height = Math.Clamp(lines.Count, 1, 9) * 25 + 8;
        var list = new ListView
        {
            View = View.Details, HeaderStyle = ColumnHeaderStyle.None, FullRowSelect = true, MultiSelect = false, ShowItemToolTips = true,
            Location = new Point(20, 142), Size = new Size(width - 40, height), TabStop = false,
        };
        list.Columns.Add("", 210);
        list.Columns.Add("", width - 40 - 210 - 26);
        // the row height of a list view comes from its image list
        list.SmallImageList = new ImageList { ImageSize = new Size(1, 24) };
        foreach (var line in lines)
            list.Items.Add(new ListViewItem([line.Action, line.What])
            {
                ToolTipText = line.What, Font = line.Weakens ? _strong : Font, ForeColor = line.Weakens ? Color.Firebrick : SystemColors.WindowText,
            });
        Controls.Add(list);
        var y = 142 + height + 10;
        if (weakens)
        {
            Controls.Add(new Label { Text = "The red lines weaken the protection: a program gets more, or you are asked less.", ForeColor = Color.Firebrick, Location = new Point(20, y), Size = new Size(width - 40, 24) });
            y += 30;
        }

        var deny = Button("Deny", false, 20, y, 290);
        Button(lines.Count == 1 ? "Allow" : "Allow all of these", true, 330, y, 290);
        Controls.Add(new Label
        {
            Text = $"KeyKnock then does exactly this, once. Values are not shown. No answer in {seconds} s means no.",
            Location = new Point(20, y + 50), Size = new Size(width - 40, 24), ForeColor = SystemColors.GrayText, Font = _small,
        });
        ClientSize = new Size(width, y + 82);

        // Deny has the focus, so a stray Enter or Space never allows.
        CancelButton = deny;
        var timer = new System.Windows.Forms.Timer { Interval = seconds * 1000 };
        timer.Tick += (_, _) => { Allowed = null; Close(); };
        FormClosed += (_, _) => timer.Dispose();
        Shown += (_, _) => { timer.Start(); SetForegroundWindow(Handle); ActiveControl = deny; };
    }

    Button Button(string text, bool answer, int x, int y, int width)
    {
        var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(width, 40), UseMnemonic = false };
        b.Click += (_, _) => { Allowed = answer; Close(); };
        Controls.Add(b);
        return b;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _title.Dispose(); _small.Dispose(); _strong.Dispose(); }
        base.Dispose(disposing);
    }

    [DllImport("user32.dll")] static extern bool SetForegroundWindow(nint window);
}
