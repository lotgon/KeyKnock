# Status

Last updated: 2027-01-01. Update this file in the same commit as the work.

## Works

| Feature | How it was verified |
|---|---|
| SSH agent (issue 90): keys with `kk ssh add`, logins and signed commits after a question with user and server, permissions per server and user, `kk ssh config` | tests against a real OpenBao through the real pipe and the socket file of Cygwin. By hand on 2026-12-27, made-up keys: ssh of Windows (9.5p2) and of Git Bash (10.2p1) logged in to a test server on the same computer with Ed25519 and RSA, commits signed with both; signatures of all kinds of keys, ECDSA too, checked by `ssh-keygen`. The test server took no ECDSA login. On the owner's PC the same day: he allowed the question, and ssh of Windows logged in to a VM with an Ed25519 key of his. His other logins stopped after `kk ssh config`, because their key was only in the ssh-agent of Windows; his file was put back, and since 0.3.1 KeyKnock passes such keys on. Tried with his ssh-agent and a throw-away store: logins to GitHub and Bitbucket, `git ls-remote`, also from Git Bash. With 0.3.1 and `kk ssh config` on his PC (2026-12-28) the logins with keys that KeyKnock does not have work, GitHub from Git Bash too |
| Installer (issue 9): programs in Program Files that only an administrator can replace, `kk` in `PATH`, started as the user through Explorer; an update while KeyKnock runs and while `kk run` runs; an update that can not go through leaves the programs of before; uninstalling leaves the store; a copy from another folder is taken over (its OpenBao, the start with Windows) | `installer/test.ps1` on a computer of GitHub at every pull request (since 2026-12-26). **Not checked:** the pages of the installer, the administrator prompt, a first installation without a store up to the end of the setup window, an AI agent that does it all from `docs/for-ai-agents.md`. **Known gap:** when another account gives the administrator rights, the uninstaller leaves the start with Windows of the user, which then points to nothing |
| Secrets window (issue 7): names, descriptions, last read, reads in 7 and 30 days, permissions; no value, and no line in the history from looking | a test of the window against a real OpenBao; seen as pictures, dark. The owner looked at the picture and agreed on 2026-12-26 |
| SSH keys window, apart from the secrets: every key with its servers, last use, permissions, and the files that are still there; who used them, also what was denied. In the list of secrets sorting by a column and "Copy the name" | tests with a made-up `.ssh` folder, the window against a real OpenBao; seen as a picture. On the owner's PC since 0.3.4. Not tried: hashed `known_hosts`, Linux, macOS |
| A store whose OpenBao file is gone (issue 30): said in a window, nothing is begun in its place, a backup brings it back beside the old history, and what goes wrong leaves the folder as it was | tests against a real OpenBao; the window seen as a picture, dark. Not seen with `KeyKnock.exe` itself |
| History (issue 30): an error of OpenBao is "FAILED, a problem of OpenBao" and not "REFUSED, no rights"; a read through `kk` that OpenBao did not answer has a line | tests: made-up audit records, and a real OpenBao whose process is frozen |
| Backup page (issue 30): how many secrets were changed after the last backup, and that KeyKnock does not see whether a cloud drive has sent the file | test of the window |
| Tray icon on Windows 11: the setup window tells the owner to switch it on and opens Settings > Taskbar; KeyKnock also sets `IsPromoted` = 1 in `HKCU\Control Panel\NotifyIconSettings\<id>` when Windows has no value yet | manual run. A running Explorer ignores that value: even promoted, a new icon stayed hidden (KeyKnock and a test icon from PowerShell); icons switched on in Settings show at once. It may help after Explorer restarts, not checked. 0.2.0 did not find its icon when it was installed: Windows lists `Program Files` as a number in braces (repaired 2026-12-27) |
| `keyknock.log`; a second start says "already running"; a store from `KEYKNOCK_DATA` is announced in a balloon; failing rule reads retried from 2 s up to a minute and reported once | tests for the history part; manual run of the second start |
| Changes with a click (`kk set`, `import`, `ask`, `client`): one window for an order, Deny and no answer change nothing, weakening lines marked and first | test against real OpenBao (answers injected); used by the owner on the real store, Allow only |
| No way around it: writes by `default`, by KeyKnock's own account, by an account with a loose policy, unknown paths, other spellings of a path | test; two copies of the code with the protection broken made it fail |
| Update of a store without a phrase (made before 2026-12-22). **Only the C# version could do it**: such a store has to be opened once with 948f53b first | test on a store put back into the older form; the window driven by a test program. The owner made the phrase for the real store on 2026-12-23: `seal.bin` is gone, reads go on |
| Giving up the owner password: typed once more at the start, or removed with the phrase, while KeyKnock runs and while it is locked; wrong words change nothing; the account of the phrase is refused outside a recovery | tests against a real OpenBao 2.7.4; the windows driven by a test program and seen as pictures; `KeyKnock.exe` itself in Windows Sandbox: password typed, gone, the next start asks nothing; the same on the owner's store (2026-12-23) |
| An AI agent that knows only `docs/for-ai-agents.md` installs KeyKnock on a clean Windows, moves a project with a `.env` to it, and the project runs without its `.env` | Windows Sandbox, 2026-12-27, made-up secrets: 0.2.0 from the release page, then a build of 0.2.1 because 0.2.0 could not open its windows. The administrator prompt was not seen: the Sandbox has none |
| A clean computer: `kk restore` from the file and the phrase alone, then KeyKnock starts by itself after a restart of Windows and gives secrets, without network and without .NET | Windows Sandbox, a self-contained build (2026-12-23) |
| Readable copy: every value in a KeePass file with every backup, opened with the phrase; wrong words, another folder, a new phrase, a changed byte, texts that XML can not hold, a failure of the copy alone | tests against a real OpenBao, read back by our own code; a file with difficult values opened by KeePassLib, the library of KeePass itself (2026-12-23). The windows driven by a test program and seen as pictures, and the copy made there opened by KeePassLib too. **Not checked:** KeePassXC and the phone apps. Not used by the owner yet |
| Settings window: the three pages, switching on backups, back up now, another folder, a new phrase for an older store, a question window that stays enabled meanwhile | driven by a test program on temporary stores and seen as pictures (2026-12-23); "Start KeyKnock with Windows" was not clicked, and only 100% display scaling was looked at |
| An OpenBao that hangs is started again, while KeyKnock runs and while it starts; a waiting question does not count as a hang | test against a real OpenBao whose process is frozen (2026-12-23). The real hang has a known cause since 2026-12-23 and is avoided, see `openbao-notes.md` |
| No owner password: setup and restore without one, a new phrase, the link that opens the OpenBao page once, a password changed on the page itself, a saved key that does not fit | test against a real OpenBao; the windows driven by a test program and seen as pictures; the link followed in a browser: a new one, one with an expired login by token and by password (2026-12-23). The menu item itself was not clicked by a test |
| Setup window on the first start of `KeyKnock.exe` (phrase, typing it, then the tray) | driven by a test program on a temporary store, up to "Start KeyKnock" |
| `kk setup`: store (one `secrets` mount), users, `default` account, policies, phrase, root token revoked | test against a real OpenBao 2.7.4; manual run on made-up data |
| Records by company and service with fields; two accounts of one service | test; manual run (`acme/jira-viewer`, `acme/jira-admin`, `acme/gitlab`) |
| Every read is recorded and published as an event, with program, folder and reason | test; manual run from two project folders |
| `default` account: two project folders use the same record, no client created | test; manual run |
| `kk run`: checks every variable first; a missing record or field starts nothing, reads nothing and prints the `kk set` commands (exit code 4) | test; manual run |
| `kk run`: one read per record, values reach the program, exit code passed through, values masked, `--only` | test; manual run |
| `kk vars`: record, set up or missing, asks or not, comment; no value | test (output checked for values); manual run |
| Ask rules (`kk ask add`, patterns with `*`): no answer, Deny, Allow once | test (answers injected); the corner/question windows of this version were not looked at |
| "For 1 hour", "acme/* for 1 hour" (until 2026-12-24 "This record for 1 hour", "All of acme/* for 1 hour") | test (answers injected) |
| The question windows of 2026-12-24: one main button, "Details", an unsigned program is never shown as signed, the name of a new record can be copied | tests of the windows; looked at as pictures, light and dark. On the owner's PC since 2026-12-24; the owner answered a question there: "much better", small flaws come later. Whether "Details" was opened is not known |
| A description for every record (issue 60): `kk describe`, `--about`, from the comments of `keyknock.env`; in `kk list`, `kk vars`, the question, the notes of the KeePass copy; the right comes to an older store by itself | tests against a real OpenBao; the windows as pictures. OpenBao shows it under "Metadata" of the record (seen on a throwaway server) |
| Servers of others kept in our own store (issue 37, step 2): no program gets the login, also not with KeyKnock's own account; a refused password is sent once, also by eight at the same time and after a restart; permissions go when the address, mount, folder or account changes; an older store gets the right by itself | tests with two real OpenBao |
| A program reads from a server of others (issue 37, step 3): records here and there in one question, a line for each, no line no value; a server that says no or is down is said before anybody is asked; an open question about a server that was changed gives nothing | test against two real OpenBao |
| The page "Servers" in the settings (issue 37, step 4): add, check, change, remove; a refused login is sent again only by "Try again" | a test of the window against a second real OpenBao; looked at as pictures, light and dark. Not tried with a server that somebody else runs |
| The place in a name, `kk:work@acme/jira`, and the place by default (issue 37, step 6): short names go to the chosen place only, a missing record is named where it is, nothing is written under a name that means a server, ask rules hold everywhere | tests against two real OpenBao, of `kk` too; the page "Servers" as a test of the window |
| `kk list` and `kk vars` with servers of others (issue 37, step 5); the KV version is found out at every login | tests of `kk` against a second real OpenBao, also when it is down |
| Who asks (issue 28): process, parents, signer; a claimed name only as claimed; question, answer and read with one request id | tests with real processes (two renamed copies of curl, one through `cmd`); seen in the windows, started from Git Bash under Claude Code |
| First read asks, always / an hour / once, one permission taken back, kept over a restart, edited on the OpenBao page, an ask rule is stronger, one window for the records of one process, a window that closes when another answer covers it, an older store gets the right by itself (issue 29) | test against a real OpenBao; the windows driven by a test program on a temporary store and seen as pictures (2026-12-23). On the owner's store since 2026-12-23, not used for a whole day yet |
| Ask rules in OpenBao: no program may write them (`default` gets 403); a change is recorded and shown; a new rule holds for the very next read | test |
| A restricted client (`--as`, `KEYKNOCK_CLIENT`) gets only its list; a refusal starts nothing (exit code 5) | test |
| The owner is not asked | test |
| `kk import --to acme`: same lines and comments, secrets replaced by record names, a stored value reused | unit test for the rewrite; manual run on a made-up `.env` |
| `kk set --from-env NAME`: moves a value from another tool without showing it | manual run on the demo store |
| No value in the history file | test and manual run |
| OpenBao keeps working after refused questions | test (write and read after refusals) |
| Questions as named fields (secret or server, key, who, why), for all kinds of questions | tests of the windows; every kind seen as a picture, dark; the owner chose it from a picture. On the owner's PC since 0.3.4; the owner saw one there on 2026-12-29: "not bad", and asked for pictures |
| The icon of the asking program at the top of a question, for signed programs on Windows | test that reads the icon of a real program; seen as pictures, dark, with the icons of real programs. On the owner's PC since 0.3.11 (2026-12-30) |
| Pictures in the questions, before the first line and on the main button; the lines of a change under each other | tests of the windows; every kind seen as a picture, dark. On the owner's PC since 0.3.5 |
| Lines about SSH logins: the server first, then the user, the key apart from both, in the corner, the details, the history and the permissions | tests of the windows; corner and details seen as pictures. On the owner's PC since 0.3.6 |
| The owner's names for servers, and the access of an SSH key, in the question, the details, the SSH keys window and the history; `kk ssh name` (0.3.17, in place of the link to `known_hosts`) | tests against a real OpenBao through the real pipe, and of the windows; seen as pictures, light. On the owner's PC since 2027-01-01, with his names for seven servers and five keys |
| A wrong password at a login of OpenBao, and every other request that OpenBao answers with a mistake, is a failure in the history (0.3.18); before, the login had no line and the rest looked done | test against a real OpenBao. On the owner's PC since 2027-01-02 |
| A wrong line in `keyknock.env` leaves out only the words about its own record; a name that another server has, or that looks the same, is said before it is saved (0.3.18) | tests of `kk` and of the window |
| A question says for which program, and for what, "Always" and "1 hour" hold | tests of the windows; seen as pictures, dark. On the owner's PC since 0.3.8 |
| `kk settings`: the audit log and the folder of the backups, after the owner's click | tests against a real OpenBao with a made-up HSM: denied, allowed, a key for another site refused, KeyKnock closed in the middle of the first backup, the settings changed while the question was open. On the owner's PC since 0.3.14 (2026-12-31) |
| What a secret gives (`kk access`, `--access`) as the first line of a question, red for "Full..."; words for a whole team in `keyknock.env` | tests against a real OpenBao and of the windows; seen as pictures, the owner chose it from one. On the owner's PC since 0.3.15 (2026-12-31), with the words of 17 records |
| A wrong line in `keyknock.env` stops neither a value nor a program; a note with a secret in it is refused | tests. On the owner's PC since 0.3.16 (2027-01-01) |
| The site of a record: `kk site`, `--site`, in the question, the secrets window, `kk list`, the KeePass copy; the settings of HSM fill in the address of the chosen key | tests against a real OpenBao and of the windows; seen as pictures. On the owner's PC since 0.3.13 (2026-12-31), with the sites of 16 records |
| The token of the bot or the key of HSM out of a record, chosen or added on the settings page; a changed key is taken at once | tests against a real OpenBao with a made-up place: one read for many messages, a wrong key and then the right one, a restart. On the owner's PC since 0.3.12 |
| The audit log in VictoriaLogs, as a web address | once by hand on 2026-12-30 against VictoriaLogs 1.55.0 in a container: lines and heartbeats read back, also by the fields of the event |
| The audit log in HSM: the lines, the state of the backups, alive. Telegram gets only what needs a look | tests with a made-up place; and once by hand on 2026-12-30 against HSM 3.46.38 in a container, the three sensors read back over its API: a wrong key, a backup, one that failed. Since 0.3.11 a fourth one, `Changes`, tried only with the made-up place. On the owner's PC all four arrive in the owner's own HSM since 2026-12-31. Not tried: its warnings |
| The audit log in Telegram or at a web address, heartbeat, alerts (issue 6): in order, over a dead place and a restart of KeyKnock, a deleted history is said, no value goes out, the address is in no window and no history | tests against a real OpenBao with made-up places on the same computer; the page seen as a picture, dark. Not tried: the real Telegram, a real service for the heartbeat, the orange icon after three minutes, the warning about an old backup |
| Windows that come up by themselves do not take the keyboard | the corner window of the installed 0.3.4 and 0.3.6 watched on the owner's PC on 2026-12-29, 10 seconds each; the question has the same setting and was watched on made-up data before |
| Details of one line, with a click in the corner window or in the history | tests of the windows; seen as pictures, dark. On the owner's PC since 0.3.3 |
| Corner window | seen by the owner on 2026-12-21 (demo on made-up data); at the owner's wish it is now semi-transparent (opacity 0.75) |
| Nightly backup, the phrase, the weekly restore check, `kk backup`, `kk restore` (issues 4, 5) | tests against a real OpenBao: only the phrase opens the file; a changed file, a missing folder and a backup that does not open are noticed; a restore from file and phrase alone gives back values, ask rules and clients, with a new owner password; a program that reads from the copy during the check gets no value. The windows and the `kk` commands: driven on a temporary store and seen as pictures. The schedule itself (03:00, after a night off) only as a calculation. Not used by the owner yet |

**The program is the Rust version** (`rust/`, in use on the owner's PC since 2026-12-23, see [rust.md](rust.md)). The first version, in C#, was removed on 2026-12-26; lines of the table above from 2026-12-23 and before were mostly checked with it. The Rust version: the core, 45 tests pass with `KEYKNOCK_BAO` set (Windows, 2026-12-23), 13 of them with a real OpenBao: first read
and permissions, the door, changes, attacks around it, a frozen OpenBao, backups and their check, the KeePass copy (read by the `keepass` crate too), the phrase,
closing in the middle of the work. One store was used by both versions in turn: made by C#, opened and changed by Rust, opened again by C#, and each restored a backup
of the other. `kk`: 9 more tests, three of them run it as a program of its own against a real KeyKnock and OpenBao (every command, exit codes, masked output, import, setup and
restore). By hand on Windows: the first setup with typed words that do not show, Ctrl+C while typing, output that is not UTF-8,
`kk run` without any console, the window of Git Bash. The tray and the windows (`rust/tray`): 22 tests, the windows drawn without a screen and seen as pictures, light
and dark; the program itself on made-up data. "Do not disturb" is new and only in this version. What was not tried is listed in [rust.md](rust.md).

## Never verified

- **Nobody has clicked a button in the question window.** The window was on screen (found by
  enumerating windows: visible, topmost, foreground, centre) three times and ran out each time.
- The question window, the history window, the tray menu items, "Start with Windows" (issue 2
  was paused by the owner after the corner window; issue 12 is done, so it can resume). The folder
  in the corner, question and history windows was added in issue 12 and nobody has seen it yet.
- A question that waits longer than eleven minutes, for example over a night.
- **`kk` on macOS.** The tests ran on a Mac of GitHub for the first time on 2026-12-24: core, tray and windows pass, three tests of `kk` (`rust/kk/tests/kk.rs`) never ended.
  The Keychain was asking a user who was not there; since 2026-12-26 the tests give it a key that is open to every program.
  One test written on 2026-12-27 did not, and every run on macOS ended at the limit of 40 minutes until 2027-01-02, so the tests of the tray did not run there. With a real user macOS asks: see "For stage 6" in `rust.md`.
- A long run (days), sleep and wake of the PC, several questions at once from different clients.
- OpenBao versions other than 2.7.4.
- The SSH agent with a key of KeyKnock and a server on the internet, on Linux or macOS (only the tests), with a login by ECDSA, and with `scp`, `sftp` or a `git push`.

## Known defects

- OpenBao can hang when its database file grows (see `openbao-notes.md`); avoided up to 64 MB.
- A program that runs inside a go-between only, such as an agent that is a Node script started from a terminal, is taken for the terminal.
- A restore stops with a clear message when a port is taken; a new store takes another port by itself.
- If OpenBao does not start again after a recovery that set the new password, the window says "It failed" although the
  password is new (seen in the code, never happened).
- Output masking hides the value and its usual encodings (base64, hex, URL, JSON), not parts of it and nothing else that a program makes of it.
- `kk run --allow-env`: the list of refused variables is in `env_file.rs`, `changes_what_runs`. A program can have others that KeyKnock does not know.

## Repository state

- Releases, unsigned, each with the owner's OK: `v0.2.0` (2026-12-26), `v0.2.1` (2026-12-27), `v0.3.0` (2026-12-27, SSH agent), `v0.3.1` (2026-12-28, keys of the agent of before), `v0.3.2` (2026-12-28, page "SSH keys", sorting and copying in the secrets window), `v0.3.3` (2026-12-28, a click in the corner window shows details), `v0.3.4` (2026-12-29, questions as named fields, SSH keys in a window of their own), `v0.3.5` (2026-12-29, pictures in the questions), `v0.3.6` (2026-12-29, SSH logins with the server first). 0.3.9 is on the owner's PC without a release (2026-12-30). No topics.
- CI: `rust.yml` (Windows, Linux, macOS), `installer.yml`, `claude-review.yml`.

## Issues

[90](https://github.com/lotgon/KeyKnock/issues/90), the SSH agent, is built and released in `v0.3.0` (2026-12-27). Since 2026-12-28 his ssh asks KeyKnock. His main key is in KeyKnock since the same day: logins to GitHub from ssh of Windows and of Git Bash and a `git push` went through it. Next: his other servers, then the key out of the ssh-agent of Windows and its files deleted. Pageant only when somebody needs it.

Suggested order: 1, then 2 (resume the live check: question window, history, tray menu; the
corner window is done) and 3, then 4 → 5 → 6, then 11 when the owner says go. 7, 8, 9, 10 are
independent of the backup work; 10 needs 9.

| # | Issue | Needs |
|---|---|---|
| [1](https://github.com/lotgon/KeyKnock/issues/1) | Make the project findable: topics and README opening | code pushed |
| [2](https://github.com/lotgon/KeyKnock/issues/2) | Live check of the windows by the owner | |
| [3](https://github.com/lotgon/KeyKnock/issues/3) | Small defects: `kk set` history line, `kk` timeouts, how long a question may wait | done 2026-12-27: gone with the Rust version, tests added. `kk` does not say how long is left: a question has no time limit now. Not tested: what `kk` says while OpenBao hangs (KeyKnock starts it again) |
| [4](https://github.com/lotgon/KeyKnock/issues/4) | Nightly backup with status in the tray | done 2026-12-22, on the owner's store since 2026-12-23 |
| [5](https://github.com/lotgon/KeyKnock/issues/5) | Restore command and weekly restore check | done 2026-12-22, on the owner's store since 2026-12-23 |
| [6](https://github.com/lotgon/KeyKnock/issues/6) | Audit log outside the PC, heartbeat, alerts | built 2026-12-29, off by default. On the owner's PC since 0.3.9. HSM as a third place since 0.3.10 (2026-12-30), because the owner wants to see a failed backup there and not every line in Telegram. Switched on by the owner on 2026-12-31, with HSM. Tried on 2027-01-01 with a made-up error: the warning about a failed backup reached the owner, after the product was put into a folder of HSM (without one HSM drops every message silently). Closed |
| [7](https://github.com/lotgon/KeyKnock/issues/7) | Secrets overview window | done 2026-12-26; closed |
| [8](https://github.com/lotgon/KeyKnock/issues/8) | `kk run`: mask encoded forms, refuse dangerous variables | done 2026-12-27 |
| [9](https://github.com/lotgon/KeyKnock/issues/9) | First release: an installer into Program Files that an AI agent can run, and the agent moves the project to it | the installer and its texts are built 2026-12-26. First release `v0.2.0` with the owner's OK of 2026-12-26 (push a tag `v<version>`, `installer.yml` makes a draft, publish it only with the owner's OK). An agent installed it on a clean Windows by the page and moved a project 2026-12-27; what it stumbled over is corrected in 0.2.1. Left: signing |
| [10](https://github.com/lotgon/KeyKnock/issues/10) | Announcement drafts for the owner to publish | 9 |
| [11](https://github.com/lotgon/KeyKnock/issues/11) | First real use: setup by the owner, moving projects from `.env` | 2, 4, 5, 12 and the owner's "go" |
| [12](https://github.com/lotgon/KeyKnock/issues/12) | Secrets by company and service, shared project file, one default account | done 2026-12-21; closed |
| [13](https://github.com/lotgon/KeyKnock/issues/13) | Confirm changes with a click in a window instead of the owner password | done 2026-12-22; used by the owner on 2026-12-22 (15 records in one window, one ask rule) |
| [28](https://github.com/lotgon/KeyKnock/issues/28) | Show who really asks | done 2026-12-23; on the owner's store since then: one question answered with "once" |
| [29](https://github.com/lotgon/KeyKnock/issues/29) | Ask at the first read, remember the answer, take it back | done 2026-12-23; on the owner's store since then: one question answered with "once" |
| [30](https://github.com/lotgon/KeyKnock/issues/30) | Small gaps from the review | done 2026-12-26. The history is still not in a backup, the restore window says so |
| [36](https://github.com/lotgon/KeyKnock/issues/36) | A hang of OpenBao in which `sys/seal-status` still answers | done 2027-01-01 (0.3.18): a login of an account that does not exist is tried once a minute. Tested with a stand-in that answers only the status; the real hang was not made again |
| [37](https://github.com/lotgon/KeyKnock/issues/37) | Connect to an OpenBao that somebody else runs | **paused by the owner on 2026-12-26, see the top of `external.md`**; 41; designed 2026-12-24, see `external.md`; all 6 steps are built; tried on 2026-12-25 with a throwaway OpenBao 2.7.4 on another machine of the home network, over https with a CA of its own, a throwaway store and the installed `kk`: reads, refusals, KV version 1, a wrong password, the server sealed and stopped, the place by default. The owner added a server on the page "Servers" on 2026-12-26. Not tried: a server that somebody else really runs |
| [38](https://github.com/lotgon/KeyKnock/issues/38) | Corner window: history and take back | done 2026-12-24 (Rust), on the owner's PC since then; its buttons were not clicked by a person yet |
| [39](https://github.com/lotgon/KeyKnock/issues/39) | MCP server | the door of 37, which is built |
| [52](https://github.com/lotgon/KeyKnock/issues/52) | `kk new`: a new token into the store and a GitHub secret | done 2026-12-24 (Rust), tested with scripts in place of Claude Code and GitHub CLI, and on the same day once for real on Windows: the owner made a Claude token, it went into the store and a GitHub secret, and Claude took it. Not tried: a pasted token of a real service; macOS |
| [60](https://github.com/lotgon/KeyKnock/issues/60) | A description for every record | done 2026-12-24 (Rust), on the owner's PC since then |
| [41](https://github.com/lotgon/KeyKnock/issues/41) | Rewrite in Rust | stages 1 to 5 of 6 done; the C# code was removed on 2026-12-26. Left: Linux and macOS as places to use it, see `rust.md` |
