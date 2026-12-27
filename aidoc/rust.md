# The rewrite in Rust

Decided by the owner on 2026-12-23: Rust first, then the new parts of concept 2.0 (issues 37-39). Issue [41](https://github.com/lotgon/KeyKnock/issues/41).
Why: KeyKnock is to run on Windows, Linux and macOS, and those parts change the core, so they are written once.

## Rules

- **Older files stay readable.** The store, the locks, the backups and `keyknock.env` are still in the formats of the C# version. Test files of older versions are in
  `rust/core/tests/exchange` (made-up values) and stay there: a backup may be opened after years. The other files of a store (`open.bin`, `backup.json`, `clients.json`) have no such test: the owner's
  store was made by the C# version and opens every day.
- **The C# version was removed on 2026-12-26**; the last commit with it is 948f53b. Below, "the C# version" only says where a difference comes from.
- `unsafe` code only in the small modules that talk to the operating system.

## Stages

| Stage | What | State |
|---|---|---|
| 1 | Without the system: phrase, locks, encryption, backup file, record names, `.env` files, output mask (`rust/core`) | done 2026-12-23 |
| 2 | Core: data folder and the protection of the saved key per system, OpenBao as a child process, audit hook, who asks, permissions, changes, backups, KeePass copy, recovery. The door of issue 37 (`kk` → KeyKnock → OpenBao) is part of it from the start | done 2026-12-23, see below |
| 3 | `kk` (`rust/kk`) | done 2026-12-23, see below |
| 4 | Tray and windows (`rust/tray`, the program is `KeyKnock.exe`) | done for Windows 2026-12-23, see below |
| 5 | The switch on the owner's PC; then the C# code is removed | switched 2026-12-23, see below; removed 2026-12-26 |
| 6 | Linux and macOS as places to use it; an external OpenBao, MCP, the installer | |

## Per system

| | Windows | Linux | macOS |
|---|---|---|---|
| Saved key | DPAPI (as today) | Secret Service (GNOME Keyring, KWallet) | Keychain |
| Who asks | TCP table, parent processes, Authenticode | `/proc`; a program is known by its path | `libproc`; by its path, the code signature is still to come |
| End OpenBao with KeyKnock | job object | a small `/bin/sh` that waits for the end of a pipe, and then ends OpenBao | the same |
| Tray | `tray-icon` | `tray-icon` needs GTK; `ksni` does not | `tray-icon` |

On Linux and macOS the keyring holds one key for a data folder, and the files in `keys/` are encrypted with it. The first four rows are written and tested, the
tray only on Windows.

## The core (stage 2)

What is different from the C# version, on purpose:

- **The door** (`door.rs`). `kk` sends what it wants to KeyKnock itself: read, check, list, change, backup. KeyKnock holds the login of the account, looks who asks,
  asks the owner once for everything the command needs, and only then reads. It does not depend on the audit hook, so it will work for an OpenBao somebody else runs
  (issue 37). The hook stays as the second lock for programs that go straight to our own OpenBao. A read through the door carries a number that only this process
  knows, and the hook lets exactly that read through without asking again.
- **Both sides of the door prove themselves.** A new key at every start (`keys/door.bin`). `kk` sends a random text first and goes on only when the answer was made with
  that key: while KeyKnock is closed, anybody can take its port.
- **A password goes only to our own OpenBao.** Before every login KeyKnock checks that the process it started, and no other one, listens at 127.0.0.1 with this port.
  Listeners at other addresses (0.0.0.0 too) do not count: the system prefers the exact address.
- No login is left behind: the door logs out whatever came of a request, and a login of a client lives an hour at most.
- Closing waits for a change the owner has allowed, a new phrase and a backup.
- **Who asks** is found by both ends of the connection with their addresses: another program can use the same port number at 127.0.0.2.
- **No owner password** and no store without a phrase. A store of the C# version whose owner still has a password opens with the recovery phrase, once.
- OpenBao's lockout after five wrong passwords is off: any program could shut KeyKnock out for 15 minutes, and the passwords are random.
- At most 50 records in a question; the door asks about more in one question after the other. 5 questions of one program and 20 of all at a time; the rest is refused.
- An answer changes only what the window showed: rules are added to the list as it is then, and a record or field made meanwhile is not replaced.

Found by three independent reviews of this code on 2026-12-23. What the C# version had too is fixed there as well.

Known and left: a program with the path, size and time of a signed one passes for it until KeyKnock restarts (Windows); a data folder that was not empty before the setup
keeps its access rights (Windows); many failed logins make the history grow; nothing limits the number of connections.

## `kk` (stage 3)

The same commands, options and exit codes as the C# version. It talks to KeyKnock through the door only: it has no login and never sees an ask rule being decided.
Different on purpose:

- **An unknown option is an error.** The C# version ignored it: with a mistyped `--only` the program got every secret of the project.
- `kk run` of a project without secrets, or with `--only` of none, needs no running KeyKnock.
- `kk run -- tool.cmd` does not look into the current folder, only `.\tool.cmd` does (a rule of Rust's standard library, and safer); the message says so.
- `kk import` writes the new file before it asks, as `keyknock.env.new`: afterwards only the renaming can fail.
- `kk setup` and `kk restore` give 3, not 2, when it can not be done now (a port in use with `--port`, no OpenBao).
- `.sh` and `.ps1` get their interpreter on Windows only; elsewhere the first line of a script says how it runs.
- A signal to end `kk run` (Linux, macOS) goes on to the program; when the program has ended and only something it left behind holds its output, the signal ends `kk`. When nobody reads the output any more, the pipe of the program closes too.
- A typed line that the system would cut off (macOS: 1024 characters) is refused: such a value goes through a pipe.
- The window of Git Bash without ConPTY is a pipe for programs of Windows and can not hide what is typed: `kk` says so instead of showing the secret.
- `kk status` says whether KeyKnock itself answers, not whether some OpenBao has the port.

An independent review on 2026-12-23 found ten defects, all fixed. The worst was in the C# version too: `kk import` took the first line of a value with several lines (a
private key), copied the rest into `keyknock.env`, the file to commit, and named parts of it on the screen. Such a file is refused now, by line numbers only, and so are
escaped quotes, whose value was cut off.

## Tray and windows (stage 4)

The same windows as in the C# version, drawn with egui. `main.rs` holds the program, `windows.rs` the open windows, `link.rs` the way from the background to the
windows and back (a window never waits), one file for every window. `system.rs` has all calls of Windows. Different on purpose:

- **Do not disturb** (owner's wish, 2026-12-23: a question came up over a game). While a program fills the whole screen (a setting, on by default) or while it is
  switched on in the menu of the icon, nothing comes up and a question is refused at once. It never allows anything; what has "always" goes on. Afterwards one note
  says how many questions were refused. `SHQueryUserNotificationState` tells about the full screen; it saw the owner's game. A remote desktop or a browser in
  full screen counts too, therefore the setting. A question or a note that is on the screen when it begins goes away within a second; the question counts as refused.
- **The look of a question** (owner, 2026-12-24, after the window of another program): who asks and its signer or folder, the question as the heading, the reason as a quote (it is
  the program's word, not KeyKnock's), one line of buttons. Few styles: heading, text, small grey text; blue is only the main button (`look::main_button`), at the lower right of
  every window. All else is behind "Details". A warning that changes the answer (KeyKnock can not see which program asks, red lines of a change) is never hidden there.
  "Allow once" is blue, but the focus is on "Deny": Enter allows nothing, because the window comes up while the owner types.
- A question does not take the keyboard focus. Its buttons that allow something work only after 0.7 seconds: a click meant for what lay under the window does nothing.
  The time starts again whenever another question closes, so the second click of a double click can not answer the one below.
- **A question waits until it is answered** (owner's wish, 2026-12-23), at the lower right of the screen like that of a firewall, not in the middle. Several stand on top of each
  other; the corner window moves to their left. Modes in which a question goes away by itself may come later: `QuestionSeconds` in `settings.json` (0: no limit) is there
  for them and for the tests.
  - When the program gives up or ends, its question stays and says so: an answer that is kept (1 hour, always) helps the next read, an allowed change is still made.
  - It gives way when the program asks for the same record again, when there are too many questions, and a change also when any other change waits.
  - OpenBao ends a request after 90 seconds by itself; `default_max_request_duration` in its configuration is a year for this. A read held for 115 seconds gave the value.
  - `kk` has no time limit of its own; an AI agent usually has one for its commands. Not checked: an agent that ends only its shell leaves `kk` waiting, and then
    every new try opens one more window, up to 5.
  - A read of several records: permissions that cover some of them are looked at again after the owner has answered about the others.
- **A new token** (issue 52; `core/src/new_token.rs`, `terminal.rs`, `AskToken` in `question.rs`). `kk new` asks through the door (`/new`). KeyKnock looks first whether it can
  work (the programs are there, GitHub CLI may write to the repository), then asks, and the same window shows how the work goes; "Stop" or closing it ends it while the browser is
  open. The lock of the changes is held during the question only; a question for a token that is pasted does not take it, and does not give way once the owner has begun (opened the page or pasted), because the token is made meanwhile. Who waited behind it for the same gets its result and no second question. For Claude it runs `claude setup-token` in a hidden terminal (ConPTY, `portable-pty`) of 1000 columns and
  takes the token from the screen as `vt100` draws it, only when it stands alone on a line and the text after it is there: a part of a broken one must not be saved. Tried to the end with Claude Code 2.1.170 on Windows. The token is saved first and then goes to
  `gh secret set` through its input. The copy is a "read" line in the history, and `copied_to` beside the token says where it is. If the copy fails, the token stays and the command
  says so (exit code 3). A program chooses a kind and a record; it can give neither a command nor an address of a page. Codex has no command that makes a token (0.171.0): the
  owner makes it on the page of ChatGPT and pastes it into a hidden field.
- **The corner window says why nobody was asked** and can act (issue 38): a line of a read ends in "always allowed", "allowed until 15:04" or "you allowed it"; "History" opens
  the history at this record; "Take back", only where a permission exists, ends every permission that covers this read ("acme/*" for an hour as a whole). The reason
  is in the history line of the read too (`Always`, `Until`, `Asked`); older lines have none. A click counts only when the lines stood still
  for half a second before it and during it; the same read again is counted in its place.
  Moving the mouse over the lines keeps them for 5 seconds; a mouse that only lies there does not.
- Notes of KeyKnock itself (the backup failed, backups are off) come in the corner window, not as balloons of Windows.
- A new phrase, the readable copy and "another owner password" are pages of the settings, not windows of their own.
- Light and dark, as the system is set.
- After a mistake in a window KeyKnock ends and says so; the C# version went on.
- A question that is higher than the screen scrolls.
- One KeyKnock for a data folder (`running.lock`), not for a Windows user. Two versions at the same time stop at the port.
- A store that still has an owner password opens with the recovery phrase only.

Tested (`rust/tray/src/tests.rs`): the windows without a screen, read and pressed as a screen reader does it, with a real OpenBao behind the setup and the settings.
Seen as pictures, light and dark. The program itself on made-up data: icon, corner, a question about a change, history; no focus taken, no CPU time when idle, 90 MB.
"Do not disturb" in the running program: chosen in the menu a question was refused after 0.5 s without a window; with another program in full screen an open question
went away and the next one was refused at once; afterwards a note came. The menu was driven by messages, not by hand.
Not tried: a real click on the icon (do the settings then come to the front?), Exit to the end, the file dialogs, other display scalings, the first start of the
program itself, a mistake (panic) in a window. Linux and macOS only compile: placing the windows, autostart and the full screen are for stage 6.

For stage 6, found by reading eframe, and one trap found by the checks on GitHub:

- **Trap:** the library of the icon (ksni) switches zbus to tokio for the whole program, and then the library of the keyring panics on a thread of tokio. The core asks
  the keyring on a thread of its own.
- **macOS: `kk` can not read the key silently.** The Keychain gives an entry only to the program that made it (KeyKnock, or `kk setup`). For any other one macOS asks the
  user, and the program waits as long as that takes. This is why three tests of `kk` never ended on GitHub, seen in the stack of the waiting test on 2026-12-26. Now the
  tests of `kk` put a made-up key there that is open to every program (`share_key`), in a Keychain made for the tests (`rust.yml`): in the one of the login on GitHub
  such an entry was still asked about. The program itself is unchanged. For stage 6 it has to be decided: one signature
  for both programs (an Apple developer account, paid), one program that is also `kk`, or `kk` that needs no key and only talks to KeyKnock.
- **macOS: an idle KeyKnock would show no question.** The hidden main window counts as covered, and eframe then runs `logic` but opens no windows. Try
  `ViewportCommand::RequestPaintWhileHidden`. Wayland may do the same.
- Linux without a tray (plain GNOME): the settings open at the start, but once they are closed there is no menu and no Exit.

Known: egui keeps the typed text of a field for Ctrl+Z, also after the window is closed; `look::forget` takes it away for every field, but freed memory is not wiped.
eframe does not run a minimized window, so windows that KeyKnock waits for can not be minimized. egui draws with OpenGL 2 or newer. On a Windows without it (some virtual machines and remote desktops; in Windows Sandbox it failed once, three minutes after the start, and worked later) KeyKnock starts itself again with DirectX 12, which needs no graphics card (`with_directx` in `main.rs`, since 2026-12-27); `KEYKNOCK_DRAW=directx` takes it at once. It is not the first choice because it takes about 250 MB of memory instead of 60. With both built in, eframe itself would choose wgpu: `main.rs` names the renderer. On Linux and macOS KeyKnock says so and does not start.

### What was learned about egui

A throwaway program with eframe 0.38 and tray-icon 0.29 on Windows 11, watched from outside, before the real one:

- A corner window and a question window come up on top and **do not take the keyboard focus** (never in 20 seconds of samples).
- Idle: no CPU time in 2 seconds, 68 MB of memory; the file is 7 MB. Cyrillic is drawn.
- **Trap:** eframe always shows its main window after the first frame, also with `with_visible(false)`. Make it 1 by 1, outside the screen, without decorations, and send
  `ViewportCommand::Visible(false)` in the first `ui`, and only there: every command asks for the next frame, and KeyKnock would draw without end. After that `App::logic` still runs on `request_repaint` and can open the other windows with `show_viewport_deferred`.

Why egui: MIT/Apache, no browser engine in a program that shows secrets' names and takes the phrase. Slint is GPL or its own licence; Tauri brings a WebView.

## The switch (stage 5)

2026-12-23, on the owner's store, the same data folder and ports: a backup by the C# version, a copy of its program folder beside it, KeyKnock stopped, all files but
`bao.exe` replaced by `KeyKnock.exe` and `kk.exe`, started. It took about a second. Records, ask rules, accounts and the variables of a project are listed the same as
before, a backup was written. For three days the way back was the copy of the program folder; no trouble came up that needed it.
