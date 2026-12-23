# Status

Last updated: 2026-12-23. Update this file in the same commit as the work.

## Works

| Feature | How it was verified |
|---|---|
| Tray icon on Windows 11: the setup window tells the owner to switch it on and opens Settings > Taskbar; KeyKnock also sets `IsPromoted` = 1 in `HKCU\Control Panel\NotifyIconSettings\<id>` when Windows has no value yet | manual run. A running Explorer ignores that value: even promoted, a new icon stayed hidden (KeyKnock and a test icon from PowerShell); icons switched on in Settings show at once. It may help after Explorer restarts, not checked |
| `keyknock.log`; a second start says "already running"; a store from `KEYKNOCK_DATA` is announced in a balloon; failing rule reads retried from 2 s up to a minute and reported once | tests for the history part; manual run of the second start |
| Changes with a click (`kk set`, `import`, `ask`, `client`): one window for an order, Deny and no answer change nothing, weakening lines marked and first | test against real OpenBao (answers injected); used by the owner on the real store, Allow only |
| No way around it: writes by `default`, by KeyKnock's own account, by an account with a loose policy, unknown paths, other spellings of a path | test; two copies of the code with the protection broken made it fail |
| Update of a store made by an older KeyKnock: works as before until it gets a phrase, then no file opens it by itself | test on a store put back into the older form; the window driven by a test program. The owner made the phrase for the real store on 2026-12-23: `seal.bin` is gone, reads go on |
| The phrase and the owner password: the start needs the password; the phrase sets a new one, while KeyKnock runs and while it is locked; wrong words change nothing; the account of the phrase is refused outside a recovery | test against a real OpenBao 2.7.4. All windows (setup, start, forgotten password, phrase, backups, restore) driven by a test program on temporary stores and seen as pictures; the owner made the phrase in its window. Killing KeyKnock between the two writes of a new password was not tried |
| `KeyKnock.exe` started on a store with a phrase: OpenBao does not run before the password, a wrong password opens nothing, the right one starts OpenBao | the program itself on a temporary store, on a hidden desktop (2026-12-22) |
| Readable copy: every value in a 7z archive with every backup, opened with the phrase; wrong words, another folder, a new phrase, a failure of the copy alone | tests against a real OpenBao and 7-Zip 24.08; the window driven by a test program; the archive opened by hand with 7-Zip. Not used by the owner yet |
| Settings window: the three pages, switching on backups, back up now, another folder, a new phrase for an older store, a question window that stays enabled meanwhile | driven by a test program on temporary stores and seen as pictures (2026-12-23); "Start KeyKnock with Windows" was not clicked, and only 100% display scaling was looked at |
| An OpenBao that hangs is started again, while KeyKnock runs and while it starts; a waiting question does not count as a hang | test against a real OpenBao whose process is frozen (2026-12-23). The real hang was seen once and can not be made at will |
| No owner password: setup and restore without one, removed and set again, a new phrase, the link that opens the OpenBao page once, a password changed on the page itself, a saved key that does not fit | test against a real OpenBao; the windows driven by a test program and seen as pictures; the link followed in a browser: a new one, one with an expired login by token and by password (2026-12-23). The menu item itself was not clicked by a test |
| Setup window on the first start of `KeyKnock.exe` (password twice, phrase, typing it, then the tray) | driven by a test program on a temporary store, up to "Start KeyKnock" |
| `kk setup`: store (one `secrets` mount), users, `default` account, policies, phrase, root token revoked | test against a real OpenBao 2.7.4; manual run on made-up data |
| Records by company and service with fields; two accounts of one service | test; manual run (`acme/jira-viewer`, `acme/jira-admin`, `acme/gitlab`) |
| Every read is recorded and published as an event, with program, folder and reason | test; manual run from two project folders |
| `default` account: two project folders use the same record, no client created | test; manual run |
| `kk run`: checks every variable first; a missing record or field starts nothing, reads nothing and prints the `kk set` commands (exit code 4) | test; manual run |
| `kk run`: one read per record, values reach the program, exit code passed through, values masked, `--only` | test; manual run |
| `kk vars`: record, set up or missing, asks or not, comment; no value | test (output checked for values); manual run |
| Ask rules (`kk ask add`, patterns with `*`): no answer, Deny, Allow once | test (answers injected); the corner/question windows of this version were not looked at |
| "This record for 1 hour", "All of acme/* for 1 hour", cancel | test (answers injected) |
| Ask rules in OpenBao: no program may write them (`default` gets 403); a change is recorded and shown; a new rule holds for the very next read | test |
| A restricted client (`--as`, `KEYKNOCK_CLIENT`) gets only its list; a refusal starts nothing (exit code 5) | test |
| The owner is not asked | test |
| `kk import --to acme`: same lines and comments, secrets replaced by record names, a stored value reused | unit test for the rewrite; manual run on a made-up `.env` |
| `kk set --from-env NAME`: moves a value from another tool without showing it | manual run on the demo store |
| No value in the history file | test and manual run |
| OpenBao keeps working after refused questions | test (write and read after refusals) |
| Corner window | seen by the owner on 2026-12-21 (demo on made-up data); at the owner's wish it is now semi-transparent (opacity 0.75) |
| Nightly backup, the phrase, the weekly restore check, `kk backup`, `kk restore` (issues 4, 5) | tests against a real OpenBao: only the phrase opens the file; a changed file, a missing folder and a backup that does not open are noticed; a restore from file and phrase alone gives back values, ask rules and clients, with a new owner password; a program that reads from the copy during the check gets no value. The windows and the `kk` commands: driven on a temporary store and seen as pictures. The schedule itself (03:00, after a night off) only as a calculation. Not used by the owner yet |

`dotnet test` with `KEYKNOCK_BAO` set: 78 tests pass (2026-12-23, an OpenBao that hangs).

## Never verified

- **Nobody has clicked a button in the question window.** The window was on screen (found by
  enumerating windows: visible, topmost, foreground, centre) three times and ran out each time.
- The question window, the history window, the tray menu items, "Start with Windows" (issue 2
  was paused by the owner after the corner window; issue 12 is done, so it can resume). The folder
  in the corner, question and history windows was added in issue 12 and nobody has seen it yet.
- A question that waits longer than 70 seconds.
- A long run (days), sleep and wake of the PC, several questions at once from different clients.
- OpenBao versions other than 2.7.4.

## Known defects

- `kk set` of a new record writes a `NotFound` line by `owner` before the `Write` line (issue 3).
- OpenBao sometimes never answers the deletion of a mount (see `openbao-notes.md`). KeyKnock does not
  delete mounts.
- The setup and a restore stop with a clear message when a port is taken, but do not take another port (issue 9).
- If OpenBao does not start again after a recovery that set the new password, the window says "It failed" although the
  password is new (seen in the code, never happened).
- `kk` may crash with an unhandled exception when OpenBao does not answer.
- Output masking hides the exact value only.

## Not written yet

Forwarding of the history, alerts, the secrets overview window, a release.
The README says so in its status note; keep that note true.

## Repository state

- Code and the guide for `.env` files are committed. Check `git status -sb`: at the time of
  writing `main` was ahead of `origin/main` and waiting for the owner's `git push`.
- No release, no tags, no topics, no CI.

## Issues

Suggested order: 1, then 2 (resume the live check: question window, history, tray menu; the
corner window is done) and 3, then 4 → 5 → 6, then 11 when the owner says go. 7, 8, 9, 10 are
independent of the backup work; 10 needs 9.

| # | Issue | Needs |
|---|---|---|
| [1](https://github.com/lotgon/KeyKnock/issues/1) | Make the project findable: topics and README opening | code pushed |
| [2](https://github.com/lotgon/KeyKnock/issues/2) | Live check of the windows by the owner | |
| [3](https://github.com/lotgon/KeyKnock/issues/3) | Small defects: `kk set` history line, `kk` timeouts, how long a question may wait | |
| [4](https://github.com/lotgon/KeyKnock/issues/4) | Nightly backup with status in the tray | done 2026-12-22, not used by the owner yet |
| [5](https://github.com/lotgon/KeyKnock/issues/5) | Restore command and weekly restore check | done 2026-12-22, not used by the owner yet |
| [6](https://github.com/lotgon/KeyKnock/issues/6) | Copy of the history outside the PC, heartbeat, alerts | 4 for the backup alerts |
| [7](https://github.com/lotgon/KeyKnock/issues/7) | Secrets overview window | |
| [8](https://github.com/lotgon/KeyKnock/issues/8) | `kk run`: mask encoded forms, refuse dangerous variables | |
| [9](https://github.com/lotgon/KeyKnock/issues/9) | First release: an installer into Program Files that an AI agent can run, and the agent moves the project to it | 2, 4, 5 |
| [10](https://github.com/lotgon/KeyKnock/issues/10) | Announcement drafts for the owner to publish | 9 |
| [11](https://github.com/lotgon/KeyKnock/issues/11) | First real use: setup by the owner, moving projects from `.env` | 2, 4, 5, 12 and the owner's "go" |
| [12](https://github.com/lotgon/KeyKnock/issues/12) | Secrets by company and service, shared project file, one default account | done 2026-12-21; closed |
| [13](https://github.com/lotgon/KeyKnock/issues/13) | Confirm changes with a click in a window instead of the owner password | done 2026-12-22; used by the owner on 2026-12-22 (15 records in one window, one ask rule) |
