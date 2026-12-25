# Architecture

## Processes

```
program ──kk run──▶ OpenBao (bao.exe, 127.0.0.1:8200) ──audit record──▶ KeyKnock.exe (127.0.0.1:8202)
                        ▲          child process of KeyKnock                 │ tray, windows, history
                        └──────────────── 200 = go on, other = refuse ───────┘
```

- **`KeyKnock.exe`**: WinForms tray app, .NET 10. Starts `bao.exe` as a child inside a Windows job
  object (kill on close), restarts it with backoff when it dies. Hosts a Kestrel endpoint for the
  audit device. Shows the corner window, the question window, the history window.
- **`bao.exe`**: unmodified OpenBao (tested with 2.7.4). Not bundled; the user downloads it.
- **`kk.exe`**: command line client. Talks to OpenBao over HTTP like any other client.
- **`KeyKnock.Core`**: shared library used by both.

While KeyKnock is closed, OpenBao is not running, so nothing can be read.

## The audit hook: the centre of the design

OpenBao's `http` audit device POSTs a record to KeyKnock twice per request: `type=request` before
the request runs, `type=response` before the answer is sent. KeyKnock is the only audit device,
and OpenBao refuses a request when no audit device accepted the record. So:

| Stage | What KeyKnock does | Effect |
|---|---|---|
| `request`, anything but a read of secret values, a login or a few harmless look-ups (`Gate.cs`), by somebody other than the owner | answers 403 and records `Refused`, unless it is KeyKnock's own write for an allowed change | the default is no: a path KeyKnock does not know is refused, even when a policy allows it |
| `request`, a read of `secrets/data/<record>` by somebody other than the owner | passes when this program has a permission for this record (see "Who asks, and permissions"; under an ask rule only a 1-hour one counts); otherwise writes `Ask` to the history, shows the question window and **holds the HTTP answer**; then answers 200 (allowed) or 403 | the owner decides before the value leaves OpenBao; works for every client, not only `kk` |
| `response` | turns the record into an `AccessEvent`, writes it to the history file (flushed to disk), shows the corner window, answers 200 | no record, no secret: an exception here is a 500, and OpenBao then refuses the request |

Details that matter (`KeyKnockHost.cs`):

- `bao.exe` is started again when it ends, and also when it hangs: every 5 seconds KeyKnock asks `sys/seal-status`, and after three times
  10 seconds without an answer it ends the process (about 35 seconds). That path is not audited, so a question that waits for the owner does not
  look like a hang. Not during the setup or a restore, which block OpenBao for a while.
- **A password goes only to KeyKnock's own OpenBao.** While `bao.exe` is down, any program can take its port. So before every login KeyKnock checks that the
  process it started, and no other one, listens at 127.0.0.1 with this port (`BaoServer.Check`; somebody at 0.0.0.0 does not matter, Windows prefers the exact address). `kk` logs in by itself and can not check this; in the Rust version it does not log in any more.
- A login that nobody ends stays in OpenBao, and in every backup, for 32 days. So `kk` logs out when it is done, and a login of a new client lives an hour at most.
- OpenBao's lockout (five wrong passwords, then the right one is refused too for 15 minutes) is off: any program could shut KeyKnock out, and the passwords are random.
- The hook checks the header `X-KeyKnock-Hook` against a secret generated at every start and
  passed to `bao.exe` in the environment: only the OpenBao that KeyKnock started can report.
- Decisions are cached by `request.id`, because OpenBao may send the records of one request more
  than once. The error `response` record of a refused request is skipped (the refusal is already
  in the history).
- Ask rules are the record `keyknock/data/ask` in OpenBao (field `patterns`: record names or patterns
  with `*`, such as `acme/jira-admin`, `*/prod-*`). No program may write it; `kk ask` goes through the
  change window. The tray reads the rules at start,
  again as soon as the hook sees a write to the `keyknock` mount (not awaited inside the hook, because
  OpenBao waits for the hook's answer; a read that may ask waits for that reload instead), and once a
  minute. **While the rules are unknown, every read asks.** Every rule added or removed is recorded as
  an `Admin` line by `ask rules`, next to the `Write` of `keyknock/ask`. Only reads in the
  `secrets` mount can ask; successful reads of the rules are not shown (they are no secret, and `kk`
  reads them on every run).
- `GET /refusal/{client}/{record}` returns `Denied` or `NoAnswer` for 15 seconds after a
  refusal. `kk` uses it to print a clear message, because OpenBao itself only says
  "internal error" (HTTP 500).
- The owner (user `owner`) is never asked. A request OpenBao refuses by itself (no rights, bad
  token) never opens a question.
- `X-KeyKnock-Program` (what `kk` is going to start), `X-KeyKnock-Why` and `X-KeyKnock-Folder` are what the client says; windows and history
  show them only as that. These headers and `X-KeyKnock-Change` are enabled for auditing at setup.
- Records live in the one kv mount `secrets`; events and the history name them without it
  (`acme/jira-viewer`).

## Who asks, and permissions (`CallerProgram.cs`, `Permissions.cs`)

**Who asks** is what KeyKnock sees, not what the client says. The two ends of the connection, addresses and ports, lead to a process (another
program can use the same port number at 127.0.0.2), that one to its parents
(a parent must have started before its child, because Windows reuses numbers). `Chain` is all of them, such as `kk < node < bash < claude`,
up to Explorer or a service. `App` is the nearest one that is not a go-between: `kk`, shells, interpreters, the programs of Windows (`System32` and the like,
not `C:\Windows\Temp`) and those that come with Git (not a project in a folder `git`), as well as terminals and editors, only run something for somebody else. When there are only go-betweens (a scheduled task with PowerShell, a command typed in a terminal), the outermost one is taken and
the window says in red that a permission holds for everything started through it.

`App` is `claude.exe (signed by Anthropic, PBC)` for a file with a valid Authenticode signature inside, because the path of a program that updates
itself changes with every version; otherwise the full path. The file name alone is never enough. Unknown process, or a file KeyKnock may not
look at: `App` is empty, and only "once" is offered.

**Limit:** a program of the same Windows user can start `claude.exe`, or run inside it, and is then taken for it. This is order, not a wall.

**Permissions** (`Permission`: account, `App`, record, since, until):

- The first read of a record by a program asks: Deny, once, one hour, always. Under an ask rule: Deny, once, one hour for the record or for `company/*`;
  a lasting permission does not count there.
- Lasting ones are the record `keyknock/data/permissions` in OpenBao; no program may read or write it. Those for an hour are in memory only. All are listed under Settings >
  Permissions, where one can be taken back; the next read asks again. The owner can also edit the record on the OpenBao page: it is read again at once.
- **One question for many records:** reads of one process that follow each other within 0.3 seconds (1.5 at most in all) share a window and an answer, so `kk run` reads all its records at once.
  When an answer covers another open question, that window closes by itself.
- An answer that can not be saved holds once, with a message. "Take back" holds at once: the permission leaves the memory before OpenBao gets the new list.
  When OpenBao does not take that list, KeyKnock goes on ignoring the old entry and tries again at every reload, until it is closed.
- A lasting permission names one record exactly. A read of a name with `*` in it is refused without a question: in rules and hour permissions that is a pattern.
- A store made before this: at the start KeyKnock logs in with the random owner password it keeps and gives its own account the right to write the record
  (`CheckMayRemember`). When the owner still has a password of their own, that happens after they type it; until then "always" is not offered.
- History: question, answer and read have the same `RequestId`.

## Changes: a click instead of the owner password (`Changes.cs`)

A yes is about the lines in the window. Rules are added to and taken from the list as it is at that moment, and a record or field somebody made while the
question was open is not replaced. Closing KeyKnock waits until an allowed change is written.

`kk set`, `kk import`, `kk ask add|remove` and `kk client set|remove` do not write to OpenBao. They POST a
`ChangeOrder` (the changes with their values, reason, program, folder) to `/change` on the hook port, with the
OpenBao token of their own login in `X-KeyKnock-Token`. KeyKnock:

1. looks the token up: that is who asks (401 without one; a web page can not send the header);
2. checks every change and works out what it does now (`Plan`): new record, new field, replace, ask rule,
   client. One bad change refuses the whole order (400), a change that changes nothing asks nothing;
3. shows `ChangeForm` with those lines, never a value. Lines that weaken the protection (an ask rule removed, a
   client that may read more, compared with its policy in OpenBao) are red and first;
4. after Allow makes exactly these changes itself, with the account `keyknock`. Deny or no answer: 403.

- `kk describe` and `--about` (Rust version) are such changes too: KeyKnock's account may only `patch` `secrets/metadata/*`, and the window shows the old and the
  new text; a text that changed while the window was open is not overwritten. `kk new --about` fills only an empty description, because its window does not show the old one. A description that holds a value of the same order is refused, and one from a comment is left out without a word, so that the values get stored; other secrets in it KeyKnock can not know.
- The window shows what KeyKnock will do, not what a program claims. One order is one window, orders wait for
  each other, a permission is used once.
- The account `keyknock` may write records, the ask rules, `client-*` policies and users other than `owner` and
  itself, and can not read a value of the owner's records. It may read the logins to servers of others, see below. Its password lies in `keys\tray.bin` (DPAPI), so a program of the same
  Windows user could log in with it: therefore each allowed order gets a random number, sent in
  `X-KeyKnock-Change`, and the hook refuses every write, and every look at a server, without a number of a running order and one of its paths.
- The history has `AskChange`, the answer, and a `Write` or `Admin` line by the account that asked.
- A record is changed with PATCH, so KeyKnock does not read its other fields.
- `kk import` compares its values with stored ones through the account of the caller; records that ask are left
  out and named.
- A store made before 2026-12-22 lacks these rights. The tray finds out at start (`sys/capabilities-self`) and shows
  `PhraseForm`, which updates the store too. Until then reads work and changes answer 409.

## The phrase, and no owner password (`Locks.cs`, `Recovery.cs`)

Five random words on paper bring everything back. In the first version there is no owner password (owner, 2026-12-23): KeyKnock opens
by itself after the Windows login. The code for a password stays in `KeyKnock.Core`, tested, because it may come back; no window and no
command sets one.

```text
recovery phrase  --Argon2id--> \
                                 store key --> seal key --> OpenBao's data
random password  --Argon2id--> /          \-> backups
      made by KeyKnock; keys\open.bin holds it and the store key, under DPAPI
```

- **`keys\lock.bin`** (`StoreLocks`, also under DPAPI): the random store key locked twice, with the phrase and with the password of
  OpenBao's user `owner`, and the seal key encrypted with the store key. One file, replaced as a whole. A backup opens only with the phrase.
- **`keys\open.bin`**: the store key and the random owner password. `StoreLocks.OpenSaved` opens the store with it at the start. Never in a
  backup. So copied files are as safe as the Windows password, and a program of the same Windows user can read everything, past the questions.
- Argon2id takes 256 MB, 3 passes, about 0.7 seconds. The phrase is stored only for the readable copy (see Backups).
- **The OpenBao page** opens with a link that logs in (`PageLink`): OpenBao wraps the login (`X-Vault-Wrap-TTL`) and its page
  unwraps `?wrapped_token=`, once and within a minute, so the address in the browser history is of no use later.
  The address is the page's `logout`: it drops an old login first and then takes the link. On `auth` an expired login wins, "Not authorized".
- **A store that still has an owner password:** `UnlockForm` asks for it at the next start, for the last time. When OpenBao runs, `DropPassword`
  logs in with it, writes a random one and saves `open.bin`. If OpenBao has another password (changed on its page), the start stops asking,
  and the settings offer to remove it with the phrase.
- **With the phrase** (`RecoverForm`; forgotten, or changed on the page): `RecoverOwner(phrase, null)`, from `UnlockForm` `RecoverLocked`, for which OpenBao runs for a moment.
  The phrase also gives the password of OpenBao's user `phrase`, whose only right is to write the user `owner`. The hook refuses even
  that unless a recovery runs and the connection belongs to KeyKnock's own process. OpenBao gets the new password first, then
  `lock.bin`. If KeyKnock is killed in between, do it again. The history gets one line by `recovery phrase`: `Admin`, or `LoginFailed` for wrong words.
- **New phrase, and the update of an older store:** `PhraseForm` shows new words (an older store first wants its owner password, for the last time), lets the owner type them;
  `SetPhrase` makes a new store key and locks, and the next backup is due at once. Until an older store has a phrase it works as before
  (seal key in `keys\seal.bin`, start without a password) and can not make backups.
- **The seal key stays the same** through all of this. Whoever has an older copy of the data folder with `seal.bin`, or an older backup
  with its phrase, can open the present data files too. Such copies have to be deleted.
- Owner logins that are open while the password changes stay valid until their hour ends.

## Backups (`BackupFile.cs`, `Backups.cs`)

The page "Backups" of `SettingsForm`: a folder.
`SwitchOnBackups` makes a first backup, restores it for a check, and only then saves the state (`backup.json`).

- **File** `keyknock-<id>-<date>-<time>.kkbackup`: a mark, one line of JSON (the `KeyLock` of the phrase), then the content with
  AES-256-GCM under the store key: OpenBao's snapshot, the seal key, the passwords in `keys\`, the settings, the clients. The readable
  start is bound to the content, so a changed file does not open. The lock of the owner password is not in the file, so a thief
  can not try the short password on it. The store key is in memory, so nobody types anything at night.
- **When:** due when the last backup is older than the last 03:00, looked at once a minute, so a night with the PC off is made up
  for after the start. A failure is tried again after an hour, shown, written to the history, and turns the icon orange; so does
  a backup older than two days.
- **Written** as `.part`, read again, then renamed. Kept: the newest of each of 14 days and of 8 weeks, only files with the same `<id>`.
- **Check:** once a week, and at the next backup after a failed check, the file is restored into `restore-check\` with an OpenBao on a free
  port, and all record and field names from before the snapshot must be there. The copy holds every secret, so it reports to the
  live hook with a secret of its own, and the hook lets only names through (`MayCopy`). About 14 seconds, most of it OpenBao waiting.
- **Readable copy** (`ReadableCopy.cs`, off until the owner switches it on with the phrase): `keyknock-<id>-readable-<date>-<time>.kdbx`,
  a KeePass file; its password is the recovery phrase (as `Phrase.Normalize` writes it). `acme/jira-viewer` is the entry `jira-viewer` in the group `acme`;
  `user`, `password` (or `value`) and `url` are in KeePass's own fields, the notes say which field went where.
  It is made from the restored copy, so with it every backup is checked and every value is read once; the hook lets values out of the
  restored copy only to KeyKnock's own process with a mark of this one run. The live store sees no reads and asks no questions.
  `KeePassFile.cs` writes the format KDBX 4.0 (AES-256, Argon2id with the numbers of `KeyLock`) in memory, reads it back and compares every
  value before the file goes to the folder. The file needs the words themselves, so while the copy is on, the phrase lies in `backup.json`, encrypted with the store key; a new phrase
  replaces it, a restore on another computer does not bring it back. When only this copy fails, the backup itself counts, and the icon turns orange.
- **Restore** (`kk restore`, or the button in the setup window): only where there is no store; takes the phrase, and the same ports as before.

## Data folder

`%USERPROFILE%\.keyknock`, or the folder in `KEYKNOCK_DATA`. Access rights: the user,
Administrators, SYSTEM.

| Path | What |
|---|---|
| `keyknock.log` | KeyKnock's own log (`Log.cs`): start (version, path, data folder and whether it came from `KEYKNOCK_DATA`), OpenBao start and exits, hook port, ask rules loaded or not, setup window steps, every unhandled exception with its stack. Never a value. Over 2 MB it is moved to `keyknock.log.old` at start. **Read it first when the owner reports a problem.** |
| `settings.json` | port (8200), hook port (port + 2), path of `bao.exe`, answer time in seconds (60; the Rust version has `QuestionSeconds` instead, 0: no limit). Start-up settings only: rules about access are in OpenBao |
| `clients.json` | client name → list of records it may read (`default` → `*`) |
| `keys\lock.bin`, `keys\tray.bin`, `keys\client-<name>.bin`, `keys\open.bin` | the locks of the store (see above), password of the tray user, password of each client; encrypted with DPAPI for the Windows user. `seal.bin` only in a store without a phrase |
| `backup.json` | backup folder, last backup, last check, last error. No key |
| `history.jsonl` | one JSON line per event: Time, Kind, Who (account), Secret (the record), App and Chain (seen by KeyKnock), Program, Why, Folder (what the client says), RequestId, Until, Always. Never a value. Lines before 2026-12-23 have no App: their Program may be either |
| `openbao.hcl`, the raft data folder, `openbao-server.log` | OpenBao's own files. The config has no keys in it |

`KEYKNOCK_PHRASE` exists for `kk setup` and `kk restore` in scripts and tests only. A login on the OpenBao page lives one hour.

## OpenBao setup (`Setup.cs`, done by the setup window or `kk setup`)

The first start of `KeyKnock.exe` without a store opens `SetupForm`: the path of `bao.exe` (or a button to choose it),
then the phrase, typed again from the note, then `Setup.Run`.
The window that follows points to the taskbar settings and to the backups. Then the tray starts as usual.

- Single node raft storage, listener on 127.0.0.1, UI on, `seal "static"` with the key from the
  environment (so it unseals by itself after a restart).
- `sys/init` with one recovery share. OpenBao's own recovery key is dropped, so nobody can make a root token later.
- kv v2 mount `keyknock` for KeyKnock's own records: the ask rules (`keyknock/data/ask`). Written by
  KeyKnock after a click, or by the owner; read by the tray and by every client (`kk` says when a read will wait for the owner).
  Also there: the lasting permissions, and since 2026-12-24 (Rust) the servers of others with their logins, `keyknock/data/servers/<name>`
  ([external.md](external.md)). Only the owner and the process of KeyKnock itself get the servers; the permissions can also be read with KeyKnock's own account.
- kv v2 mount `secrets` for the owner's records. A record is `secrets/data/<company>/<service>[-<role>]` or, in the Rust version, also only `<service>`, capitals allowed in the Rust version, with
  fields (`url`, `user`, `password`, or `value` for a secret with one value). The first part of the
  name needs no setup: it exists once a record is stored under it.
- Users (auth method userpass): `owner` (policy `keyknock-owner`: everything), `keyknock` (the
  tray, policy `keyknock-tray`: read the raft snapshot, carry out allowed changes, read, write, list and delete the servers of others), `default` (everything `kk` runs; may read
  every record and list the names), and one user and one policy `client-<name>` per restricted client. A client policy
  gives `read` on `secrets/data/<p>` and `secrets/subkeys/<p>` for each listed record or prefix
  (`*` allowed at the end). `subkeys` gives the field names without values: `kk` checks with it that
  every variable exists before it reads anything.
- The root token is revoked at the end of setup, and the hook refuses root from then on.

## Code map

| File | Responsibility |
|---|---|
| `src/KeyKnock.Core/Settings.cs` | `Settings` (start-up settings, the pattern match of ask rules), `DataFolder` (paths, ACL, DPAPI secrets) |
| `src/KeyKnock.Core/BaoServer.cs` | writes `openbao.hcl`, runs and restarts `bao.exe` |
| `src/KeyKnock.Core/BaoClient.cs` | small HTTP client for OpenBao; timeout 5 minutes because a read can wait for the owner |
| `src/KeyKnock.Core/KeyKnockHost.cs` | the audit hook |
| `src/KeyKnock.Core/Permissions.cs` | questions about reads, what they were answered, lasting permissions in OpenBao |
| `src/KeyKnock.Core/CallerProgram.cs` | connection → process → its parents and signer |
| `src/KeyKnock.Core/Gate.cs` | which requests pass, which are reads of values, and that everything else is for the owner only |
| `src/KeyKnock.Core/Changes.cs` | changes of records, rules and clients: checking, the question, carrying out |
| `src/KeyKnock.Core/Recovery.cs` | gives up the owner password, a new phrase, the link to the OpenBao page |
| `src/KeyKnock.Core/Locks.cs`, `words.txt` | Argon2id, the phrase and its words, `StoreLocks`, `StoreKey`, AES |
| `src/KeyKnock.Core/BackupFile.cs` | the backup file |
| `src/KeyKnock.Core/Backups.cs` | schedule, writing, check, thinning out, restore |
| `src/KeyKnock.Core/ReadableCopy.cs` | the phrase of the readable copy, and which record becomes which KeePass entry |
| `src/KeyKnock.Core/KeePassFile.cs` | writes a KeePass file (KDBX 4.0), and reads its own back as a check |
| `src/KeyKnock.Core/AccessEvent.cs` | audit record → `AccessEvent`; `AccessKind`: Read, NotFound, Ask, AskChange, Allowed, AllowedByGrant, Denied, NoAnswer, Refused, Write, Delete, LoginFailed, Admin, Backup, BackupFailed |
| `src/KeyKnock.Core/History.cs` | append and read `history.jsonl` |
| `src/KeyKnock.Core/Setup.cs` | first setup, clients (`default` and restricted ones), records, field names, ask rules, `SecretRef` (`company/service#field`, default field `value`) |
| `src/KeyKnock.Core/EnvFile.cs` | `.env` and `keyknock.env` parsing with comments, line-preserving rewrite for import, "looks like a secret" rule, `OutputMask` |
| `src/KeyKnock.Core/Project.cs` | checks the variables of a project against the store without reading values (`VarState`) |
| `src/KeyKnock/Program.cs` | tray icon and menu: History, OpenBao page, Cancel the 1-hour permissions, Settings, Exit |
| `src/KeyKnock/SettingsForm.cs` | the settings: General (start with Windows, the icon), Backups (status, folder, back up now), Recovery phrase. It opens on the page that needs the owner. The windows it opens are not modal, so a question about a secret stays answerable |
| `src/KeyKnock/Windows.cs` | texts, `CornerForm`, `AskForm`, `HistoryForm` |
| `src/KeyKnock/ChangeForm.cs` | the window that asks about changes |
| `src/KeyKnock/PagedForm.cs` | base of the windows below: pages, rows, slow work, writing down the phrase |
| `src/KeyKnock/SetupForm.cs` | the first setup window: the phrase |
| `src/KeyKnock/UnlockForm.cs`, `PhraseForm.cs` | the owner password of an older store, for the last time; a new phrase, also for an older store |
| `src/KeyKnock/RecoverForm.cs` | the window where the phrase removes an owner password |
| `src/KeyKnock/ReadableForm.cs` | switches on the readable copy: the phrase |
| `src/KeyKnock/RestoreForm.cs` | the store from a backup instead of the first setup |
| `src/kk/Program.cs` | the `kk` commands |
| `tests/KeyKnock.Tests/Tests.cs` | unit tests and four test classes against a real OpenBao |

## `kk` commands

In a project folder: `run [--why <text>] [--only <NAMES>] [--as <client>] [--file <file>] [--no-mask] -- <program>`,
`vars [--as <client>] [--file <file>]`.
Owner: `set <company/service[#field]> [--from-env NAME]` (hidden input, a pipe, or an environment variable), `new claude-token|codex-token|token <record>
[--github <owner/repository> [--github-secret NAME]]` (Rust version, see `rust.md`), `list`, `import <.env> --to <company> [--out <file>]`,
`ask [add|remove <pattern>]`, `client set <name> --read <records>`, `client list`, `client remove <name>`,
`setup [--bao <path>] [--port <n>]`, `status`.

Exit codes: 2 wrong usage, 3 KeyKnock or OpenBao (also one on a server) not available, 4 a variable has no record or field
here or on its server (nothing was started; for a server this may be known only after the owner's answer), 5 refused, denied or no answer; `kk run` otherwise returns
the program's own exit code. There is deliberately no command that prints a secret.

The account: `--as`, else the environment variable `KEYKNOCK_CLIENT`, else `default`.

`kk run` first checks every variable it will give (field names through `subkeys`, no value, no
question); anything missing or not allowed stops it before a read. Then it reads each record once.

`keyknock.env` in a project folder is committed and shared by the team: plain lines as they are,
secrets as `NAME=kk:company/service[#field]`, comments kept (the block of `#` lines right above a
variable and the text after ` #` are its comment, shown by `kk vars`). It names no client.
`kk import` rewrites a `.env` line by line into it, stores each new secret value as
`<to>/<variable-name>`, and reuses a value that is already stored in any record. The guide for people
is `docs/from-env-files.md`; the text for AI agents is `docs/for-ai-agents.md`.

## Windows

- **Corner window** (the Rust version has buttons in it, see `rust.md`): bottom right, topmost, never takes focus, semi-transparent (opacity 0.75, the
  owner's choice), up to 5 rows, hides after 10 s or on click. A row: the record, then account, what
  happened, program and the last part of the folder. Colours: green read/allowed, amber ask/change,
  red denied/refused.
- **Question window** (the Rust version differs, see `rust.md`): centre, topmost, countdown; shows account, program, folder and reason; buttons
  Deny (default), Allow once, Allow this record for 1 hour, Allow all of `acme/*` for 1 hour. No click
  within the answer time = no answer = refused.
- **History window**: newest first, with a text filter; columns include program and folder.
- All texts are in English. There is no localization.
