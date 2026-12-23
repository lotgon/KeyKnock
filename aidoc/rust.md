# The rewrite in Rust

Decided by the owner on 2026-12-23: Rust first, then the new parts of concept 2.0 (issues 37-39). Issue [41](https://github.com/lotgon/KeyKnock/issues/41).
Why: KeyKnock is to run on Windows, Linux and macOS, and those parts change the core, so they are written once.

## Rules

- **The files stay the same.** The store, the locks, the backups and `keyknock.env` of the C# version open in the Rust version and the other way round, until
  the switch is done. Each side has test files the other one wrote (`rust/core/tests/exchange`, made-up values).
- **The C# version (`src/`) stays in use** until the switch and gets fixes only. New features are written in Rust.
- Every C# test gets its Rust counterpart. A defect found on the way is fixed in both.
- `unsafe` code only in the small modules that talk to the operating system.

## Stages

| Stage | What | State |
|---|---|---|
| 1 | Without the system: phrase, locks, encryption, backup file, record names, `.env` files, output mask (`rust/core`) | done 2026-12-23 |
| 2 | Core: data folder and the protection of the saved key per system, OpenBao as a child process, audit hook, who asks, permissions, changes, backups, KeePass copy, recovery. The door of issue 37 (`kk` → KeyKnock → OpenBao) is part of it from the start | begun: audit records, the gate, history, permissions as such (`access_event`, `gate`, `history`, `permission`) |
| 3 | `kk` | |
| 4 | Tray and windows | tried, see below |
| 5 | The switch on the owner's PC, after days of both on made-up data; then `src/` is removed | needs the owner |
| 6 | Linux and macOS as places to use it; an external OpenBao, MCP, the installer | |

## Per system

| | Windows | Linux | macOS |
|---|---|---|---|
| Saved key | DPAPI (as today) | Secret Service (GNOME Keyring, KWallet) | Keychain |
| Who asks | TCP table, parent processes, Authenticode | `/proc` | `libproc`, code signature |
| End OpenBao with KeyKnock | job object | `PR_SET_PDEATHSIG` | to be found |
| Tray | `tray-icon` | `tray-icon` needs GTK; `ksni` does not | `tray-icon` |

Only the Windows column for the tray was tried. The rest is the plan, not a result.

## Windows: egui (eframe), tried on 2026-12-23

A throwaway program with eframe 0.38 and tray-icon 0.29 on Windows 11, watched from outside:

- A corner window and a question window come up on top and **do not take the keyboard focus** (never in 20 seconds of samples).
- Idle: no CPU time in 2 seconds, 68 MB of memory; the file is 7 MB. Cyrillic is drawn.
- **Trap:** eframe always shows its main window after the first frame, also with `with_visible(false)`. Make it 1 by 1, outside the screen, without decorations, and send
  `ViewportCommand::Visible(false)` in the first `ui`. After that `App::logic` still runs on `request_repaint` and can open the other windows with `show_viewport_deferred`.
- Not tried: buttons with a real click, a screen reader, other display scalings, Linux, macOS.

Why egui: MIT/Apache, no browser engine in a program that shows secrets' names and takes the phrase. Slint is GPL or its own licence; Tauri brings a WebView.
