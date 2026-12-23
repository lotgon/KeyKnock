namespace KeyKnock.Tray;

/// <summary>A window of one or more pages: a title, text, input rows, a line for problems, buttons at the bottom.</summary>
class PagedForm : Form
{
    protected const int PageWidth = 640;
    readonly Font _title = new("Segoe UI Semibold", 13);
    protected readonly Font Small = new("Segoe UI", 9), Mono = new("Consolas", 15);
    protected readonly Label Problem = new() { UseMnemonic = false };
    readonly int _left;
    bool _working;
    Control? _focus;

    /// <param name="left">Where the text begins; a window with a list of pages has it to the left of that.</param>
    protected PagedForm(string text, Icon icon, int height, int left = 24)
    {
        _left = left;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = text;
        Icon = icon;
        Font = new Font("Segoe UI", 10);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(left - 24 + PageWidth, height);
        // the result must be seen
        FormClosing += (_, e) => e.Cancel = _working && e.CloseReason is (CloseReason.UserClosing or CloseReason.FormOwnerClosing);
    }

    /// <summary>Starts an empty page. Returns where its text begins.</summary>
    protected int Page(string title)
    {
        Controls.Clear();
        AcceptButton = CancelButton = null;
        Say("");
        Problem.SetBounds(_left, ClientSize.Height - 112, PageWidth - 48, 48);
        Controls.Add(Problem);
        return Line(title, 18, 32, _title) + 4;
    }

    protected int Line(string text, int y, int height, Font? font = null, Color? color = null)
    {
        Controls.Add(new Label { Text = text, Location = new Point(_left, y), Size = new Size(PageWidth - 48, height), Font = font ?? Font, ForeColor = color ?? ForeColor, UseMnemonic = false });
        return y + height;
    }

    protected int Hint(string text, int y, int height) => Line(text, y, height, Small, SystemColors.GrayText);

    protected int Row(string text, TextBox box, int y)
    {
        Controls.Add(new Label { Text = text, Location = new Point(_left, y + 4), Size = new Size(170, 26) });
        box.SetBounds(_left + 176, y, PageWidth - 224, 28);
        Controls.Add(box);
        return y + 38;
    }

    protected static TextBox Hidden() => new() { UseSystemPasswordChar = true };

    protected Button BottomButton(string text, int fromRight, int width, Action click)
    {
        var b = new Button { Text = text };
        b.SetBounds(_left + PageWidth - 48 - fromRight - width, ClientSize.Height - 56, width, 36);
        b.Click += (_, _) => click();
        Controls.Add(b);
        return b;
    }

    protected void Say(string text, bool problem = true)
    {
        Problem.ForeColor = problem ? Color.Firebrick : SystemColors.GrayText;
        Problem.Text = text;
    }

    /// <summary>For the windows where the owner may also choose to have no password.</summary>
    protected const string NoPasswordHint = "Or leave both empty: then there is no password. KeyKnock opens by itself after you log in to Windows, and copied files are as safe as your Windows password.";

    protected static string? Chosen(TextBox password) => password.Text.Length == 0 ? null : password.Text;

    /// <summary>Two passwords as typed: what is wrong with them, or null. Both empty: no password.</summary>
    protected static string? PasswordProblem(TextBox password, TextBox again) =>
        password.Text.Length == 0 && again.Text.Length == 0 ? null
        : password.Text.Length < Setup.MinOwnerPassword ? $"The owner password must have at least {Setup.MinOwnerPassword} characters."
        : password.Text != again.Text ? "The two passwords differ." : null;

    /// <summary>Runs something slow in the background. "done" runs only when it worked.</summary>
    protected async Task Work(string text, Func<Task> work, Action done)
    {
        Say(text, problem: false);
        Busy(true);
        try
        {
            await Task.Run(work);
            if (IsDisposed) return;
            Busy(false);
            Say("");
            done();
        }
        catch (OperationCanceledException) when (IsDisposed) { } // KeyKnock is being closed
        catch (Exception x)
        {
            var expected = x is WrongPhraseException or WrongPasswordException or ArgumentException;
            if (expected) Log.Info($"{Text}: refused, {x.Message}"); else Log.Error($"{Text}: failed", x);
            if (IsDisposed) return;
            Busy(false);
            Say(expected ? x.Message : $"It failed: {x.Message}\nDetails are in {Log.File}");
        }
    }

    void Busy(bool working)
    {
        _working = UseWaitCursor = working;
        if (working) _focus = ActiveControl;
        foreach (Control c in Controls) if (c is Button or TextBox or CheckBox or Panel) c.Enabled = !working;
        // Windows moved the focus to another button meanwhile, and Enter would press that one
        if (!working && _focus is { IsDisposed: false, Parent: not null }) ActiveControl = _focus;
    }

    /// <summary>Shows a new recovery phrase and lets the owner type it from the note.</summary>
    /// <param name="last">What the last button says, and what the page says about it.</param>
    protected void AskToWriteDown(string phrase, (string Button, string Hint) last, Action back, Action done)
    {
        var y = Page("Your recovery phrase");
        y = Line("Write these five words down on paper, or into a password manager on another device:", y, 28);
        Controls.Add(new Label
        {
            Text = phrase, Font = Mono, TextAlign = ContentAlignment.MiddleCenter, BackColor = SystemColors.Window, BorderStyle = BorderStyle.FixedSingle,
            Location = new Point(_left, y + 6), Size = new Size(PageWidth - 48, 56), UseMnemonic = false,
        });
        y = Line("They bring everything back: when a password is forgotten, and from a backup when this computer is lost.", y + 78, 46);
        Hint("Whoever has the words and your files has your secrets. KeyKnock can not show the words again.", y + 4, 40);
        // no AcceptButton: a stray Enter must not skip the words
        BottomButton("I wrote it down", 0, 170, () => AskToType(phrase, last, () => AskToWriteDown(phrase, last, back, done), done));
        CancelButton = BottomButton("Back", 182, 110, back);
    }

    void AskToType(string phrase, (string Button, string Hint) last, Action back, Action done)
    {
        var y = Page("Type the phrase");
        y = Line("To be sure that it is written down correctly, type it from your note:", y, 30);
        var typed = new TextBox { Font = Mono };
        typed.SetBounds(_left, y + 8, PageWidth - 48, 34);
        Controls.Add(typed);
        Hint(last.Hint, y + 60, 44);
        AcceptButton = BottomButton(last.Button, 0, 200, () =>
        {
            if (Phrase.Normalize(typed.Text) != phrase) Say("These are not the same words. Compare with your note, or go back to see them.");
            else done();
        });
        CancelButton = BottomButton("Back", 212, 110, back);
        ActiveControl = typed;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing) { _title.Dispose(); Small.Dispose(); Mono.Dispose(); }
    }
}
