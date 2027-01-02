# Architecture

## Processes

```
kk ──/read, /change, ...──▶ KeyKnock.exe (127.0.0.1:8202) ──own login──▶ OpenBao (bao.exe, 127.0.0.1:8200)
      the door              tray, windows, history  ◀──audit record──    ▲   child process of KeyKnock
                                     200 = go on, other = refuse         │
any other program (curl, the OpenBao page) ──────────────────────────────┘
```

- **`KeyKnock.exe`** (`rust/tray`): the tray icon and the windows (egui), and in the same process the core. Starts `bao.exe` as a child that ends with it
  (a job object on Windows), restarts it when it dies. Listens on one port for the audit reports of OpenBao and for `kk` (axum).
- **`bao.exe`**: unmodified OpenBao (tested with 2.7.4).
- **`kk.exe`** (`rust/kk`): the command line. It talks to KeyKnock only, never to OpenBao.
- **`keyknock-core`** (`rust/core`): everything without windows, used by both.

The first version was written in C#. It was removed on 2026-12-26; the last commit with it is 948f53b. What is said in [rust.md](rust.md) about "the C# version" compares with that one.

While KeyKnock is closed, OpenBao is not running, so nothing can be read.

## The audit hook: the centre of the design

OpenBao's `http` audit device POSTs a record to KeyKnock twice per request: `type=request` before
the request runs, `type=response` before the answer is sent. KeyKnock is the only audit device,
and OpenBao refuses a request when no audit device accepted the record. So:

| Stage | What KeyKnock does | Effect |
|---|---|---|
| `request`, anything but a read of secret values, a login or a few harmless look-ups (`gate.rs`), by somebody other than the owner | answers 403 and records `Refused`, unless it is KeyKnock's own write for an allowed change | the default is no: a path KeyKnock does not know is refused, even when a policy allows it |
| `request`, a read of `secrets/data/<record>` by somebody other than the owner | passes when this program has a permission for this record (see "Who asks, and permissions"; under an ask rule only a 1-hour one counts); otherwise writes `Ask` to the history, shows the question window and **holds the HTTP answer**; then answers 200 (allowed) or 403 | the owner decides before the value leaves OpenBao; works for every client, not only `kk` |
| `response` | turns the record into an `AccessEvent`, writes it to the history file (flushed to disk), shows the corner window, answers 200 | no record, no secret: an exception here is a 500, and OpenBao then refuses the request |

Details that matter (`host.rs`):

- `bao.exe` is started again when it ends, and also when it hangs: every 5 seconds KeyKnock asks `sys/seal-status`, and after three times
  10 seconds without an answer it ends the process (about 35 seconds). Once a minute it also tries a login of an account that does not exist (`hang.rs`): for that OpenBao has to look into its database, and there was a hang in which only that got no answer. The names begin with a random text of this run, and the history leaves them out. The status is not audited, and the login passes the audit hook without a question (`gate.rs`), so a question that waits for the owner does not
  look like a hang. Not during the setup or a restore, which block OpenBao for a while.
- **A password goes only to KeyKnock's own OpenBao.** While `bao.exe` is down, any program can take its port. So before every login KeyKnock checks that the
  process it started, and no other one, listens at 127.0.0.1 with this port (`BaoServer::check`; somebody at 0.0.0.0 does not matter, the system prefers the exact address). `kk` has no login: it goes through the door, see [rust.md](rust.md).
- A login that nobody ends stays in OpenBao, and in every backup, for 32 days. So the door logs out when it is done, and a login of a new client lives an hour at most.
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
- The owner (user `owner`) is never asked. A request OpenBao refuses by itself (no rights, bad
  token) never opens a question.
- `X-KeyKnock-Program` (what `kk` is going to start), `X-KeyKnock-Why` and `X-KeyKnock-Folder` are what the client says; windows and history
  show them only as that. These headers and `X-KeyKnock-Change` are enabled for auditing at setup.
- Records live in the one kv mount `secrets`; events and the history name them without it
  (`acme/jira-viewer`).

## Who asks, and permissions (`caller.rs`, `questions.rs`, `permission.rs`)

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
- A store made before this: at the start KeyKnock logs in with the random owner password it keeps and gives its own account the right to write the record.
- History: question, answer and read have the same `RequestId`.

## Changes: a click instead of the owner password (`changes.rs`)

A yes is about the lines in the window. Rules are added to and taken from the list as it is at that moment, and a record or field somebody made while the
question was open is not replaced. Closing KeyKnock waits until an allowed change is written.

`kk set`, `kk import`, `kk ask add|remove` and `kk client set|remove` do not write to OpenBao. They send
an `Order` (account, reason, program, folder) and the changes with their values to `/change` of the door. KeyKnock:

1. looks who asks (`caller.rs`) and logs in with the account of the order. Only a program that can read `keys/door.bin` gets that far, not a web page;
2. checks every change and works out what it does now (`plan`): new record, new field, replace, ask rule,
   client. One bad change refuses the whole order (400), a change that changes nothing asks nothing;
3. shows `AskChange` with those lines, never a value. Lines that weaken the protection (an ask rule removed, a
   client that may read more, compared with its policy in OpenBao) are red and first;
4. after Allow makes exactly these changes itself, with the account `keyknock`. Deny or no answer: 403.

- `kk describe` and `--about` are such changes too: KeyKnock's account may only `patch` `secrets/metadata/*`, and the window shows the old and the
  new text; a text that changed while the window was open is not overwritten. `kk new --about` fills only an empty description, because its window does not show the old one. A description that holds a value of the same order is refused, and one from a comment is left out without a word, so that the values get stored; other secrets in it KeyKnock can not know.
- **Site**: the address a secret is for, in the same place as the description (`custom_metadata`, key `site`, `setup::check_site`): `http` or `https`, only
  the server and the port, because everybody sees it and the rest can hold a secret. `kk site <record>=<address> ...` (one question for many), `--site` of `kk set`. It is shown in `kk list`, the
  question, the secrets window, and is the URL in the KeePass copy when the record has no field `url`. A text on the OpenBao page that is no such address
  counts as none. It is a note, not a protection: KeyKnock can not see where a program sends a secret.
- **Access**: what a program can do with the secret, up to 100 letters, in the same place (key `access`, `setup::check_access`). `kk access <record>="<text>" ...`,
  `--access` of `kk set`. It is the first and biggest line of a question, before the name; one that begins with the word "Full" is red (`texts::is_full`). Changing a "Full" one into
  another is a red line in the window for changes: later questions would look harmless. KeyKnock does not know whether it is true.
- **Words for a whole team**: the lines `# about:`, `# access:` and `# site:` above a variable in `keyknock.env` (`env_file::Notes`). `kk` compares them with the records
  (`Door::check`, no line in the history) and asks for the difference: `kk describe` for records that are there, `kk set` for a new one. `kk vars` and `kk run` only say
  that there is something new. A line that is too long, says two things about one record or looks like `API_TOKEN=...` with a value is refused by `kk describe`; storing a value and
  starting a program go on without it. An ordinary comment still fills only an empty description.
- **Settings** (`kk settings`): the audit log on and off and the folder of the backups are changes too (`Change::AuditLogOn`, `AuditLogOff`, `BackupsTo`), with red
  lines in the window. The order names the record of a token or key, never a value, and a key whose site is known is sent nowhere else
  (`Host::key_for`): a program could name a server of its own. The recovery phrase, the readable copy, an address with a password and servers stay in KeyKnock's own
  windows. The folder of the backups does not hold `writing`: closing KeyKnock takes `backing` first, and a backup wants that one too. What the owner changed in the settings while the question was open is not overwritten.
- The window shows what KeyKnock will do, not what a program claims. One order is one window, orders wait for
  each other, a permission is used once.
- The account `keyknock` may write records, the ask rules, `client-*` policies and users other than `owner` and
  itself, and can not read a value of the owner's records. It may read the logins to servers of others, see below. Its password lies in `keys\tray.bin` (DPAPI, a keyring elsewhere), so a program of the same
  Windows user could log in with it: therefore each allowed order gets a random number, sent in
  `X-KeyKnock-Change`, and the hook refuses every write, and every look at a server, without a number of a running order and one of its paths.
- The history has `AskChange`, the answer, and a `Write` or `Admin` line by the account that asked.
- A record is changed with PATCH, so KeyKnock does not read its other fields.
- `kk import` compares its values with stored ones through the account of the caller; records that ask are left
  out and named.
- A store made before 2026-12-22 lacks these rights. KeyKnock finds out at start
  (`sys/capabilities-self`) and brings it up to date with the owner's account (`setup.rs`, `update`).

## SSH keys (`ssh.rs`, `ssh_agent.rs`, issue 90)

KeyKnock is an SSH agent: ssh, git, scp and sftp ask it for a signature and never get the key. Only what an agent of OpenSSH needs is
written, by hand: list, sign, and the extension `session-bind@openssh.com`.

- **Ways in.** Windows ssh: the pipe `//./pipe/keyknock-ssh-<port>`, for this Windows user only. Git Bash: a "socket file" of Cygwin, `ssh/agent.sock` in the data
  folder, with a port of 127.0.0.1 and a secret that the program has to send first. Elsewhere: a Unix socket at the same path. Pageant (PuTTY, WinSCP, FileZilla) is not built.
- **`kk ssh config`** puts lines at the beginning of `~/.ssh/config`, without a question, and copies the file of before to `config.before-keyknock`, the first time only. Every ssh of the computer reads
  that file and the first value counts. So the first line is an `Include` of `/c/Users/.../ssh/git|bash.conf`, which only Git Bash finds; it names the socket file. The `|` is what protects it: ssh of Windows looks for
  `C:\c\Users\...`, where every account of the computer could put a file, but Windows allows no such name. Cygwin writes U+F07C for it. Then comes the pipe.
  With them ssh asks no other agent any more, also not one that an `IdentityAgent` further down in the file names, so KeyKnock does.
- **The agent of before** (`OtherAgent`): the pipe `openssh-ssh-agent` on Windows, `SSH_AUTH_SOCK` as KeyKnock got it elsewhere, or `OtherSshAgent` in `settings.json` (empty: none). It gets every message
  that KeyKnock has no key for, word for word, with one connection per connection of the program, and `session-bind` too, so that its own limits hold. No question and no line in the history: any
  program can ask that agent directly anyway. Its keys are listed after those of KeyKnock; a key in both is KeyKnock's, but a program that asks that agent directly gets its signature, so `kk ssh add` says to take it out there.
  When KeyKnock can not read its own list, nothing is signed: the key may be in both. When that connection breaks it is not made again: the new one
  would not know that the request is a forwarded one.
- **Where a key is.** The private key is the field `ssh-private-key`, without its passphrase. The public one is in the metadata as `ssh-public-key`, `ssh-public-key-2`, ... (OpenBao takes 512 bytes a
  value). The door gives that field to nobody, `kk set` does not write it, and the hook refuses a direct read by any account but the owner's.
- **Listing asks nobody** and has no line in the history: ssh does it at every login. The list is kept in memory until the next write to OpenBao.
- **What is signed.** A login, or a file in the format `SSHSIG` (commits and tags of git). With a key of KeyKnock anything else is refused, also RSA with SHA-1.
- **Which server.** ssh hands over the host key with a signature of the server over this session, and KeyKnock checks it. The question shows the name that `~/.ssh/known_hosts` has
  for that key, else the fingerprint. What the owner calls it himself comes before both. A name is only shown: a permission is for program, key, user and host key. Without that proof only "once" is offered.
- **The owner's name for a server** (0.3.17): `ssh_server_names` in the record of the permissions, by the fingerprint of the host key, up to 40 letters. That record, because
  KeyKnock's own account may write it in every store already. It is not taken from `known_hosts` or `~/.ssh/config`: every program can write there, so there a foreign server could
  get the name of a trusted one. Set in `name_window.rs` (from the question, the details and the SSH keys window; nobody is asked), or with `kk ssh name` after the owner's yes. `kk`
  finds a server by a name only among the logins that the owner has allowed (`Host::servers_seen`), and a name that another server has already, or one that looks the same (`setup::as_it_looks`), is a red line in that question. In the window of the owner such a name needs a second press on Save: it can be the same server with a new key.
  A server with several host keys gets the name for each one that has been seen. `Signs::Login` carries the name, so the history keeps the one of that time; the SSH keys window and the
  permissions show the one of now. An older KeyKnock loses the names when it writes a permission.
- **Words for a key**: the access of its record (`kk access`, `kk ssh add --access`). In the question and in the SSH keys window it stands before the name of the record.
- **A forwarded agent** (`ssh -A`) gets no keys of KeyKnock and no signature with them: somebody on another computer would ask. Only OpenSSH 8.9 or newer tells it (`session-bind`). With an older one a
  forwarded request looks like a login to an unknown server: only "once", with a warning in the window. Other agents can not tell them apart either.
- A host certificate is taken for the key in it.
- A signature counts as a read in the secrets window: there is a `Read` line with `Signs`.
- Lasting permissions for signatures are a list of their own, `ssh_permissions`, in the record of the others. An older KeyKnock does not know it, so it can not take one for a permission to read.
- RSA signatures are made with the crate `rsa`, blinded: `ssh-key` 0.6.7 mixes up the two primes. All versions 0.9 of `rsa` have the advisory RUSTSEC-2023-0071: the time a signature takes
  may tell something about the key. Blinding makes that much harder, the advisory does not call it a fix. A program with "Always" could measure as often as it wants. Ed25519 and ECDSA do not have this.

## The phrase, and no owner password (`locks.rs`, `recovery.rs`)

Five random words on paper bring everything back. In the first version there is no owner password (owner, 2026-12-23): KeyKnock opens
by itself after the login to the system. The locks can still hold a password, tested, because it may come back; no window and no command sets one.

```text
recovery phrase  --Argon2id--> \
                                 store key --> seal key --> OpenBao's data
random password  --Argon2id--> /          \-> backups
      made by KeyKnock; keys\open.bin holds it and the store key, under DPAPI
```

- **`keys\lock.bin`** (`StoreLocks`, also under DPAPI): the random store key locked twice, with the phrase and with the password of
  OpenBao's user `owner`, and the seal key encrypted with the store key. One file, replaced as a whole. A backup opens only with the phrase.
- **`keys\open.bin`**: the store key and the random owner password. `DataFolder::open` opens the store with it at the start. Never in a
  backup. So copied files are as safe as the Windows password, and a program of the same Windows user can read everything, past the questions.
- Argon2id takes 256 MB, 3 passes, about 0.7 seconds. The phrase is stored only for the readable copy (see Backups).
- **The OpenBao page** opens with a link that logs in (`page_link`): OpenBao wraps the login (`X-Vault-Wrap-TTL`) and its page
  unwraps `?wrapped_token=`, once and within a minute, so the address in the browser history is of no use later.
  The address is the page's `logout`: it drops an old login first and then takes the link. On `auth` an expired login wins, "Not authorized".
- **A store that still has an owner password**, or whose saved key does not fit: `UnlockWindow` asks for the phrase at the start, once
  (`recover_locked`, for which OpenBao runs for a moment); while KeyKnock runs, the settings do it (`recover_owner`). OpenBao gets a random password, saved in `open.bin`.
  The phrase also gives the password of OpenBao's user `phrase`, whose only right is to write the user `owner`. The hook refuses even
  that unless a recovery runs and the connection belongs to KeyKnock's own process. OpenBao gets the new password first, then
  `lock.bin`. If KeyKnock is killed in between, do it again. The history gets one line by `recovery phrase`: `Admin`, or `LoginFailed` for wrong words.
- **New phrase:** a page of the settings shows new words and lets the owner type them from the note (`phrase_pages.rs`);
  `set_phrase` makes a new store key and locks, and the next backup is due at once.
- **The seal key stays the same** through all of this. Whoever has an older copy of the data folder with `seal.bin`, or an older backup
  with its phrase, can open the present data files too. Such copies have to be deleted.
- Owner logins that are open while the password changes stay valid until their hour ends.

## Backups (`backup_file.rs`, `backups.rs`)

The page "Backups" of the settings: a folder.
`switch_on_backups` makes a first backup, restores it for a check, and only then saves the state (`backup.json`).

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
  live hook with a secret of its own, and the hook lets only names through (`audit` in `host.rs`). About 14 seconds, most of it OpenBao waiting.
- **Readable copy** (`readable_copy.rs`, off until the owner switches it on with the phrase): `keyknock-<id>-readable-<date>-<time>.kdbx`,
  a KeePass file; its password is the recovery phrase (as `phrase::normalize` writes it). `acme/jira-viewer` is the entry `jira-viewer` in the group `acme`;
  `user`, `password` (or `value`) and `url` are in KeePass's own fields, the notes say which field went where.
  It is made from the restored copy, so with it every backup is checked and every value is read once; the hook lets values out of the
  restored copy only to KeyKnock's own process with a mark of this one run. The live store sees no reads and asks no questions.
  `keepass_file.rs` writes the format KDBX 4.0 (AES-256, Argon2id with the numbers of `KeyLock`) in memory, reads it back and compares every
  value before the file goes to the folder. The file needs the words themselves, so while the copy is on, the phrase lies in `backup.json`, encrypted with the store key; a new phrase
  replaces it, a restore on another computer does not bring it back. When only this copy fails, the backup itself counts, and the icon turns orange.
- **Restore** (`kk restore`, or the button in the setup window): only where there is no store, or a lost one (see `is_lost`): what is left of it goes into `lost-<time>/` and comes back when the restore fails, the history stays; takes the phrase (also typed with a keyboard that is switched to Russian or Ukrainian), and the same ports as before. `kk restore` refuses while KeyKnock runs.

## The audit log: the history outside the computer (`outside.rs`, issue 6)

Off until the owner switches it on, on the page "Audit log" of the settings. One place: a chat of a Telegram bot, an HSM server, or a web address that gets JSON.

- **The history is the queue.** `outside.json` holds how far `history.jsonl` was sent (a position in the file, and the time of the last line). `Host::record` wakes the sender, which never holds up a read.
  So lines survive a dead network and an end of KeyKnock, arrive in order, and one can come twice (sent, and killed before the note).
- **A shorter history** than what was sent, or a missing `outside.json`: an `alert`, then the file is read from its beginning, without the lines up to the last time that was sent (without the note: only those of the last 7 days). A history that was cut and is already longer again is not noticed.
- Nothing is saved before a first message arrived (`switch_on_outside`). Switching off writes a line and tries for 15 seconds to send it; the page says when it did not get there.
- **Telegram:** lines are put together into one message, at most one in three seconds; `Ask` and an answer that a read follows are left out (`is_repeated`). Without `all` (the default, the owner's wish: a chat full of reads is of no use) reads, missing secrets and good backups are left out too (`is_routine`), so an allowed read leaves no trace there; HSM and a web address get every line. With sound only what is `Tone::Bad` or `Admin` (`is_loud`).
  An empty chat is found with `getUpdates`, only when exactly one has written to the bot. The bot can delete its messages for 48 hours, so can a thief of the token: the page says so.
- **HSM** (`hsm.rs`): four sensors in `KeyKnock/<computer>`. `History` (string) gets every line, always with the status Ok: a line is no state. `Changes` (string) gets those of them that change something (`is_change`), so that they are not lost among the reads and a warning can be set on them. `Backup` (double, bytes) is sent when the state of the
  backups changes and when the copy starts, with the time of the backup itself; Error when the last try failed or it stays too old, and a TTL of two days for a KeyKnock that does not run. `Alive` (bool) is the
  heartbeat; its TTL alert is registered switched off. The sensors are registered only when the copy is switched on, so later changes by the owner there stay. The alert about an old backup is not sent as a line.
- **Heartbeat** every 5 minutes: a GET to an address of its own, or a POST to the web address. The same loop warns once a day when a backup stays too old (`OldBackup`): after days with the computer off KeyKnock makes one within a minute, and that is no alarm.
- A failure is tried again after 2 seconds, then ever later, up to 5 minutes. After 3 minutes (`PATIENCE`) the icon turns orange. A place that refuses a line gets the same line again: nothing is left out silently.
- Every text is cut at 1000 letters (`cut`): a program chooses the name it asks for, and a line that the place refuses as too long would stop the copy for good.
- **The token or the key out of a record** (`filled`): the place then holds `kk:my@acme/hsm` in place of the value, and `outside.bin` has no key in it. KeyKnock reads the record without a question (the owner chose it in KeyKnock's own window),
  once after a start and once after each change of the record, and keeps the value in memory: a read for every message would be a line in the history, which is a message again. Only records of this computer. The page offers no field for the value itself: "Add a new one..." opens a form that saves a new record (`Host::add_record`, without a question, never over one that is there) and chooses it. The address is no secret: a chosen key brings its site along, a new one gets the typed address as its site, and a key without a site gets the address of HSM after the first message has arrived (`Host::note_site`, without a question, and not while a question about another change is open). The header of a web address is still typed.
- https only, except to 127.0.0.1. No redirects. The address can be a secret, so windows, history and errors show only its host.
- **No wall against a program of the owner's account.** It can read `outside.bin`, put the name of any record in it with an address of its own and restart KeyKnock (it could read the store itself just as well, see "past the questions" above), or end KeyKnock, change `outside.json` or `outside.bin` and start it again: then the copy is silently off. The heartbeat shows only a KeyKnock that stays ended, not a quick restart.

## Data folder

`%USERPROFILE%\.keyknock`, or the folder in `KEYKNOCK_DATA`. Access rights: the user,
Administrators, SYSTEM.

| Path | What |
|---|---|
| `keyknock.log` | KeyKnock's own log (`log.rs`): start (version, path, data folder and whether it came from `KEYKNOCK_DATA`), OpenBao start and exits, hook port, ask rules loaded or not, setup window steps, every unhandled exception with its stack. Never a value. Over 2 MB it is moved to `keyknock.log.old` at start. **Read it first when the owner reports a problem.** |
| `settings.json` | port (8200), hook port (port + 2), path of `bao.exe` (see "Which OpenBao" below), `QuestionSeconds` (0: a question waits without a limit), the place by default, "quiet in full screen". Start-up settings only: rules about access are in OpenBao |
| `clients.json` | client name → list of records it may read (`default` → `*`) |
| `keys\lock.bin`, `keys\tray.bin`, `keys\client-<name>.bin`, `keys\open.bin` | the locks of the store (see above), password of the tray user, password of each client; encrypted with DPAPI for the Windows user. `door.bin`: the key of the door, new at every start |
| `backup.json` | backup folder, last backup, last check, last error. No key |
| `keys\outside.bin`, `outside.json` | where the audit log goes (token or key, or the record that holds it, address, header; under DPAPI); how far it was sent. Not in a backup |
| `history.jsonl` | one JSON line per event: Time, Kind, Who (account), Secret (the record), App and Chain (seen by KeyKnock), Program, Why, Folder (what the client says), RequestId, Until, Always, Signs (an SSH signature: user, fingerprint and names of the server, or what a file is for). Never a value. Lines before 2026-12-23 have no App: their Program may be either |
| `ssh/agent.sock`, `ssh/git<U+F07C>bash.conf` | the way in for the ssh of Git Bash, new at every start; the settings that lead it there |
| `openbao.hcl`, the raft data folder, `openbao-server.log` | OpenBao's own files. The config has no keys in it. When `vault.db` is gone from a store that was set up (`DataFolder::is_lost`), KeyKnock does not start OpenBao, which would begin an empty store, and offers the restore |
| `lost-<time>/` | what was left of such a store when a backup was restored in its place. The history and the logs stay where they are |

`KEYKNOCK_PHRASE` exists for `kk setup` and `kk restore` in scripts and tests only. A login on the OpenBao page lives one hour.

## OpenBao setup (`core/src/setup.rs`, done by the setup window or `kk setup`)

The first start of `KeyKnock.exe` without a store opens `SetupWindow` (`tray/src/setup.rs`): the path of `bao.exe` (or a button to choose it),
then the phrase, typed again from the note, then `setup::run`.
The window that follows points to the taskbar settings and to the backups. Then the tray starts as usual.

**Ports**: a new store takes 8200 and 8202, or when one of them is in use the next free ones (`choose_ports`). A port chosen with `kk setup --port` is never replaced.

**Which OpenBao** (`current_bao`): it gets the key of the store, so it matters. The saved path holds, unless that file is gone or lies beside another `KeyKnock.exe`
(a copy of before): then the `bao.exe` beside the running KeyKnock is taken. A path the owner chose elsewhere stays. The saved path itself is not changed.

**Installed, and ended from outside**: the installer finds KeyKnock by the title of its hidden main window, `MAIN_WINDOW` in `tray/src/main.rs` and `MainWindow` in
`installer/keyknock.iss`, which must be the same. `WM_CLOSE` to it ends KeyKnock in its own way, but not while a window is working (`is_working`: a new store, a new phrase).
A copy with `unins000.exe` beside it is an installed one: it starts with Windows after the setup, and takes over the start of a copy in another folder.

- Single node raft storage, listener on 127.0.0.1, UI on, `seal "static"` with the key from the
  environment (so it unseals by itself after a restart).
- `sys/init` with one recovery share. OpenBao's own recovery key is dropped, so nobody can make a root token later.
- kv v2 mount `keyknock` for KeyKnock's own records: the ask rules (`keyknock/data/ask`). Written by
  KeyKnock after a click, or by the owner; read by the tray and by every client (`kk` says when a read will wait for the owner).
  Also there: the lasting permissions, and since 2026-12-24 the servers of others with their logins, `keyknock/data/servers/<name>`
  ([external.md](external.md)). Only the owner and the process of KeyKnock itself get the servers; the permissions can also be read with KeyKnock's own account.
- kv v2 mount `secrets` for the owner's records. A record is `secrets/data/<company>/<service>[-<role>]` or only `<service>`, capitals allowed, with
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
| **`rust/core/src/`** | everything without windows |
| `data_folder.rs` | `Settings` (start-up settings), `DataFolder` (paths, protected secrets) |
| `system/` | what differs per system: the protection of the saved key, access rights, a child that ends with us, connection → process → signer. All `unsafe` code of the core |
| `bao_server.rs`, `bao_client.rs` | writes `openbao.hcl`, runs `bao.exe`; the HTTP client for our own OpenBao |
| `host.rs` | starts everything, the audit hook, watches OpenBao; the trait `Ui`, through which the core asks the owner |
| `door.rs` | what `kk` can ask for: read, check, list, change, new token, backup |
| `hang.rs` | notices that OpenBao hangs |
| `gate.rs` | which requests pass, which are reads of values, and that everything else is for the owner only |
| `caller.rs` | the process, its parents, and which of them is the program that asks |
| `questions.rs`, `permission.rs` | questions about reads, what they were answered, lasting permissions in OpenBao |
| `changes.rs` | changes of records, rules and clients: checking, the question, carrying out |
| `ssh.rs`, `ssh_agent.rs` | SSH keys: reading, public part, signing; the agent, and the lines in `~/.ssh/config` |
| `new_token.rs`, `terminal.rs` | `kk new`: makes a token, in a terminal nobody sees |
| `server.rs`, `servers.rs` | an OpenBao that somebody else runs: its client; the list of servers with their logins ([external.md](external.md), paused) |
| `locks.rs`, `words.txt`, `crypto.rs` | Argon2id, the phrase and its words, `StoreLocks`, `StoreKey`; AES |
| `recovery.rs` | gives up the owner password, a new phrase, the link to the OpenBao page |
| `backup_file.rs`, `backups.rs` | the backup file; schedule, writing, check, thinning out, restore |
| `readable_copy.rs`, `keepass_file.rs` | which record becomes which KeePass entry; writes a KeePass file (KDBX 4.0), and reads its own back as a check |
| `outside.rs`, `hsm.rs` | the audit log in Telegram, in HSM or at a web address, heartbeat, alerts |
| `texts.rs` | words for programs and events, for the windows and for the copy outside |
| `overview.rs` | the records with what the history knows about each, for the secrets window; no values |
| `ssh_servers.rs` | which servers each SSH key is for, from `~/.ssh/config` and the history |
| `access_event.rs`, `history.rs`, `log.rs` | audit record → `AccessEvent` and its `AccessKind`; `history.jsonl`; `keyknock.log` |
| `setup.rs` | first setup, restore, accounts and policies, records, fields, ask rules, descriptions |
| `record.rs`, `env_file.rs`, `output_mask.rs` | `SecretRef` (`company/service#field`, default field `value`); `.env` and `keyknock.env`, "looks like a secret"; `***` in the output |
| **`rust/kk/src/`** | `main.rs` the commands, `child.rs` the program that gets the secrets, `import.rs`, `typed.rs` hidden input |
| **`rust/tray/src/`** | the program `KeyKnock.exe` |
| `main.rs`, `windows.rs`, `link.rs` | the program and its menu; the open windows; the way between windows and background |
| `question.rs`, `corner.rs`, `details.rs`, `name_window.rs`, `history.rs`, `secrets.rs`, `ssh_window.rs` | the questions (`Ask`, `AskChange`, `AskToken`); the corner window; all about one line of it; the name of a server; the history; the list of secrets; the SSH keys |
| `setup.rs`, `settings.rs`, `servers_page.rs`, `outside_page.rs`, `phrase_pages.rs` | the first setup and a store that does not open; the settings and their pages |
| `quiet.rs`, `system.rs`, `icon.rs`, `look.rs` | do not disturb; calls of the desktop (autostart, taskbar, full screen); the icon; the look |
| `rust/*/tests`, `rust/tray/src/tests.rs` | tests; those that need a real OpenBao use `KEYKNOCK_BAO` |

## `kk` commands

In a project folder: `run [--why <text>] [--only <NAMES>] [--as <client>] [--file <file>] [--no-mask] -- <program>`,
`vars [--as <client>] [--file <file>]`.
Owner: `set <company/service[#field]> [--from-env NAME]` (hidden input, a pipe, or an environment variable), `new claude-token|codex-token|token <record>
[--github <owner/repository> [--github-secret NAME]]` (see `rust.md`), `list`, `import <.env> --to <company> [--out <file>]`,
`ssh add <file> --to <company/service> [--access <text>] [--about <text>]`, `ssh config [--file <~/.ssh/config>]`, `ssh list`, `ssh name <server>=<name>`,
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

The details and why they are so: [rust.md](rust.md), "Tray and windows".

- **Corner window**: bottom right, on top, never takes the focus, up to 5 rows, hides after 10 seconds. A row: the record, then account, what happened, program and
  the last part of the folder, and why nobody was asked. Colours: green read or allowed, amber ask or change, red denied or refused.
  A login with an SSH key has the server in the first line, "user ..." in the second, and the program in the third; the key is in the details (owner, 2026-12-29: which server matters most, and key and server were mixed up in one line). There, and for a long name, the buttons stand in the second line, so that the name is not cut off.
  Everywhere else it is "server (user name), key record"; the details have a field for each. There a link opens the window for the owner's own name of this server (until 0.3.16 it opened `known_hosts` in an editor). In the question this link stands only while the server has no such name.
- **Question window**: lower right, on top, without the focus; waits until it is answered. First the icon out of the file of the program (`app_icon`, Windows only), so that the owner sees at once who asks. Only for a file with a valid signature: any file can carry the icon of another program, and an icon is believed sooner than a path. No icon means: none in the file (git, gh), or not signed. A picture (`look::Picture`: an eye for a read, a pencil for changes, an arrow into a door for a login, a signature, a plus for a new token) stands before the first line and on the main button (owner, 2026-12-29).
  The first line says which program wants what, and named fields tell the rest (owner, 2026-12-28): "Access" (when it is noted, before the name: owner, 2026-12-31), "Secret" or "Server" and "Key" (or "What" for a signature of git), "Who" (signer or folder, and the folder it says it works in), "Why" (in its own words). Then the warnings, the rest behind "Details", a line that says for which program and what "Always" and "1 hour" hold (owner, 2026-12-29: the buttons did not tell), Deny and Allow. Changes and new tokens have the same fields.
- **Secrets window** (issue 7): the records by company with access (or the description, when none is noted), site, last read and how many programs read without asking; a filter, "Not read in 30 days". Beside
  the chosen one: fields, who read it last and how often, the last change of the value, who may read it without a question, restricted accounts. It asks OpenBao for names
  and descriptions only (`overview.rs`), so opening it adds no line to the history; the values stay on the OpenBao page. Records on servers of others are not in it.
  SSH keys are not in it. A click on a column sorts by it, without the companies, and a second one turns the order round. The name of a record is copied with the right mouse
  button or beside the chosen one, so that the owner can tell it to an agent.
- **SSH keys window** (owner, 2026-12-28: a key is another thing than a secret, no program gets it): the page "Keys" shows all keys at once, each with its servers: those that `~/.ssh/config` gives it with `IdentityFile` (matched by the
  `.pub` files; private files are never opened, `Include` and `Match` are not followed), and those that KeyKnock has signed a login for. Per server: login, last signature, programs that need no question.
  With hashed names in `known_hosts` a login can not be matched to its server in the settings: it gets a line of its own with the fingerprint.
  Keys that are only files are listed too (those in the settings, and all in `~/.ssh` with a `.pub` file), and a stored key says when its file is still there.
  The page "Who used them": every signature and every refusal with server, program and what started it (`Overview.ssh_uses`, the newest 2000). "History" in the corner window and in the details leads there for an
  SSH key. The history window still has all lines, and the keys stay in the same OpenBao mount as the secrets.
- **Details window** (owner, 2026-12-28): a click on a line of the corner window or of the history shows all that is known about it: program, started by, account, server key, what the program
  says (for, in, why), and whether the owner was asked. Buttons: "History", "Take back" while a permission covers it. The corner window closes with it, or with its "×" (before, a click anywhere only closed it).
- **History window**: newest first, with a filter.
- All texts are in English. There is no localization.
