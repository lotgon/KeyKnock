# Decisions and rejected alternatives

Do not reopen these without a new fact. When a decision changes, edit the line and say why.

## Made

| Decision | Reason |
|---|---|
| OpenBao is the store | Open source (MPL-2.0), mature, checks rights per client, has versions of secrets, a web UI, snapshots, and an audit device that can veto a request |
| KeyKnock is a companion, not a store | Encryption and storage are the risky part; a widely reviewed project does it. KeyKnock adds only visibility and the owner's decision |
| Approval and recording through the `http` audit device | The only hook OpenBao has; it covers every client; a failed record means no secret |
| OpenBao runs as a child process of the tray app | One thing to start. If KeyKnock is not running, there is no store to read from |
| An installer into Program Files that an AI agent can run (planned, issue 9) | The users work with agents: the agent also moves the project from `.env`. Every step is in the installer, so that agents do not each do it their own way. Program Files, because a folder the user may write to lets any program replace KeyKnock itself; the price is an administrator prompt at each update. Replaced `install.ps1` into a folder of the user (owner, 2026-12-22) |
| C# on .NET 10, not Rust (**replaced**, see the next line) | Tray icon and windows come with .NET on Windows; C# is memory safe too; the size is almost all `bao.exe`; a rewrite would mean testing everything again. The need for an installed .NET is solved by the installer bringing it along. Look at it again if a Linux or macOS version is wanted (owner, 2026-12-22). **It is wanted** (owner, 2026-12-23): KeyKnock will be rewritten to run on every OS, most likely in Rust. |
| Rust, before the new parts of concept 2.0; windows with egui | The owner (2026-12-23): "Rust first". Those parts change the core, so they are written once. The plan, the rules and what was tried: [rust.md](rust.md) |
| First release unsigned, then free signing by SignPath Foundation | It takes only projects that are already released. EV certificates no longer skip the SmartScreen warning, so paying for one brings little |
| A second, readable backup: a KeePass file (KDBX 4.0) that opens with the recovery phrase | The owner (2026-12-23): "we can make a mistake and corrupt the passwords while the tool is in development". A `.kkbackup` opens only with KeyKnock and OpenBao, so it does not protect from their mistakes. First it was a 7z archive with a text file; the owner chose KeePass the same day: many apps open it, with search, and it slows a guess down as much as our own backups do. The price: our own code writes the format, where 7-Zip did it before. KeePassLib is GPL and we are MIT, and the free .NET libraries have hardly any users, too few to hand them every secret. So after a change of `KeePassFile.cs` open a file with a real KeePass app or library (see working-rules.md) |
| One secret for the owner, the phrase; never one more for a single purpose | The first readable copy had a password of its own, and the owner refused it (2026-12-23). The price: KeyKnock has to keep the phrase, encrypted with the store key |
| OpenBao stays the store, KeePass is only the format of the copy | Compared with keypaste, a similar tool on a KeePass file, on 2026-12-23. A KeePass file is open completely once its password is typed; OpenBao gives one value at a time, and only after KeyKnock wrote it down and, for marked records, the owner agreed. The owner wants that, and later an **optional** password for especially secret things. Then the readable copy should stay off for them: it opens with the phrase alone |
| The tray menu has daily actions only; everything set up once (backups, password, phrase, start with Windows) is in the settings window | The owner asked for it (2026-12-23): backups do not belong in the main menu |
| A tray program started at logon, not a Windows service | A service has no desktop, so it can not show the windows that are the point of the product. Secrets are needed while the owner works at the PC. A service with its own account would hide the keys from the user's programs; it means two programs and administrator rights, so not now |
| One phrase of five random words brings everything back | "As in crypto" (owner, 2026-12-22): the owner writes the words down once, instead of a recovery key and a backup phrase. "The task is not to make it impossible but expensive": five of 957 words are about 50 bits, at 0.7 seconds and 256 MB of Argon2id for each guess (first 1 GB and 3 seconds; too slow for the owner). Argon2id from BouncyCastle, checked against the RFC vector; never our own cryptography |
| A passkey (WebAuthn PRF) as a second way to open a backup: put off, not in the first version | Tried on 2026-12-23 with a page on `localhost`: a passkey in Google Password Manager gives a 32-byte key in Chrome on Windows and locked a made-up secret. Opening it, also from another port, was seen only with a virtual authenticator. **Not tried:** the same key on a second computer. Put off by the owner because a login to the Google account is not enough on a new computer: it also wants the PIN of the password manager or the screen lock of an Android phone, which people forget, and a reset deletes the passkeys. The QR way needs Bluetooth on the PC. The phrase saved as a normal password does the same work without new code, so the window recommends that, and paper. If it comes back: one more `KeyLock` on the store key, always next to the phrase, never instead of it |
| No TPM | The owner does not want to depend on a chip (2026-12-22) |
| The first version has no owner password, only the phrase; the static seal key opens by itself after the Windows login | "I have too many passwords, I do not want to remember them", then "the first version we make without this password, later we may add it" (owner, 2026-12-23). Since 2026-12-22 KeyKnock asked for one after every start; an existing store gives it up after one last time. DPAPI protects copied files as well as the Windows password does: a guess can be tried offline, so the windows say that it should be long and random. The page logs in with a one-time link and not with a password in the clipboard. The price: programs of the same Windows user can get past the questions by reading KeyKnock's files. The code for a password stays in the Core, with its tests |
| Records by company and service: `<company>/<service>[-<role>]` with fields (`url`, `user`, `password`, or `value`) | The owner thinks of a secret as "the Jira of that company", used from many projects; two accounts of one service are two records. Replaced groups by sensitivity (2026-12-21) |
| One kv mount `secrets`, the company is the first part of the name | A new company needs no setup and no wait for a new mount; one path for every policy |
| "Asks the owner" is a rule on record names (patterns with `*`) | The owner marks what would hurt, wherever it lives. The 1-hour buttons are "this record" and "everything of this company" |
| Changes are allowed with a click, not with the owner password; KeyKnock makes them itself (issue 13) | The owner asked (2026-12-22). The password never stopped malware of the same Windows user; its job was that an agent or a script can not change things alone, and a click does that without an hour in which everything is open (the owner session, removed). Rejected: giving `default` the right to write and asking in the hook, because the hook sees only hashes of the content, so the window would show the program's claim |
| The phrase has an account of its own in OpenBao that may only write the owner's account | Replaced OpenBao's recovery key with its `generate-root` endpoint: that needed two restarts of OpenBao and a root token. An account needs neither, and an older store gets it with the owner password |
| The hook refuses by default: a list of what passes, not of what is dangerous | Writes now depend on KeyKnock and not only on OpenBao's rights, so an unknown path must not slip through |
| Ask rules are a record in OpenBao (`keyknock/data/ask`) that no program may write; every change needs a click, is recorded and shown | First they were in `settings.json`, which any program running as the user can edit. The owner asked (2026-12-21) to keep them in OpenBao: switching asking off needs the owner. The tray reloads them when it sees a write, without waiting inside the hook; while they are unknown every read asks |
| One account `default` for everything `kk` runs, may read every record; restricted clients only where the owner wants a short list | Most secrets are not project specific; setting up fifteen projects for one Jira is nonsense. Visibility (program, folder, reason) matters more than restriction. Replaced one client per project (2026-12-21) |
| `kk` sends its working folder (`X-KeyKnock-Folder`) | With one account the folder tells the projects apart in the corner window and the history |
| `keyknock.env` is the project's committed list of variables, comments kept, no client name | Shared by the team; each person's store holds their own credentials under the same names. The mapping "variable → record field" is in the file, because the project decides which account it uses |
| `kk run` checks every variable through `subkeys` before reading any value | A missing record must start nothing and ask nobody; the error names the `kk set` command for each, which is how a new team member learns what to enter |
| One read per record per `kk run` | One corner line and at most one question for the three fields of one account |
| The rules for AI agents are in `kk help` | The owner has to tell an agent in a strange project one thing only. A separate `kk guide` was rejected: `--help` is what everybody tries first |
| Records are named by service and account: `claude/<account>/oauthToken` | Owner's wish, 2026-12-24: one token of an account serves several tasks. So capitals are allowed in names; ask rules do not look at the case, or `acme/Prod-db` would get around `*/prod-*` |
| The login files of Claude Code and Codex are not copied into the store | They renew themselves; two users of one login can end it for each other |
| `kk import` reuses a value that is already stored | The owner's `.env` files overlap |
| `kk run` puts secrets into the environment and masks them in the output | Programs keep working as with `.env`; an AI agent that reads the output does not see the value |
| No command prints a secret | Nothing "leaks by convenience". The owner can see values in the OpenBao UI |
| The first read of a record by a program asks; the answer can be "always" (issue 29) | The owner's criteria B06-B08 (2026-12-23). For one program and one record, kept in OpenBao; for an hour in memory only. Marked records (ask rules) go on asking every time |
| A program is known by its file name and signer, without a signature by its path | A name from the client is a claim; the path of a program that updates itself changes with every version, and the owner would be asked again after each update |
| No learning period for a store in use: it simply asks, but one question for all records a run needs | A period in which everything passes would be remembered as "allowed" without anybody having decided it. The projects in use have few records, so there are few questions |
| Programs go through a door of KeyKnock's own, `kk` → KeyKnock → OpenBao (issue 37) | The audit hook works only in an OpenBao that KeyKnock starts; nobody can ask for it on a foreign server. KeyKnock then holds the login, so programs never get a token. For the local store the hook can stay as a second lock against programs that go around the door. It is built in the Rust version (owner, 2026-12-23) |
| The servers of issue 37, their logins and permissions are kept in our own OpenBao | Encrypted, in the backup, one list of permissions. Rejected: a file of its own, for people who only use a server and would then need no local store; it needs its own backup and its own way back after a new Windows |
| A server is named like the first part of its records; a record that is here is read here, all others of that name from the server | Owner, 2026-12-24: the real name of the company, nothing like "work". His company has records here and on the server, so the first part alone can not decide |
| The windows ask for a record in two fields: "From" (company, person or computer) and the name. "From" may stay empty and is then `my` | Owner, 2026-12-24: nearly always there is something to put there, but it is not always a company. "Identity" would sound like a login. Like the domain of a Windows account: `my` is the local one. **One way to write a name**, `kk:from/name`; no `name@from` beside it, so that one record never has two names (owner). The two fields are not built yet |
| What a record is for is written at the record in OpenBao (`custom_metadata`, key `description`), not only as a comment in `keyknock.env` | Owner, 2026-12-24: on the OpenBao page he saw only names. A comment of a project fills only an empty description, or two projects would overwrite each other. Who uses a record is not typed by hand: the history knows it |
| A question waits until it is answered, at the lower right (Rust version) | The owner wants to be able to ignore it for a while (2026-12-23). Refused after a time only in other modes, which may come later. The C# version has 60 s and the middle of the screen |
| Name KeyKnock, public repository, MIT licence | The owner's choice |
| Tasks are GitHub issues; knowledge for the AI is in `aidoc/` | The owner starts a new chat with only an issue number |

## Changed on 2026-12-21 (done in issue 12)

The owner rejected two parts of the first design after seeing it explained; both are replaced (see
the table above):

| Was | Became |
|---|---|
| Groups by sensitivity: `production`, `infrastructure`, `home` | Records by company and service; ask rules on record names |
| One client account per project, created by `kk import` | One `default` account; who read is shown by program and folder; restricted clients by choice |
| `keyknock.env` names a client | `keyknock.env` is the committed list of the variables, shared by the team |

## Rejected

| Alternative | Why not |
|---|---|
| `kk import --to` naming one record with all secrets of a `.env` as its fields | A `.env` mixes several services; one record per variable, renamed by the owner afterwards, is clearer |
| OpenBao Control Groups for approval | OpenBao froze completely in the demo and the cause was never found; no UI for approvals; no way to list pending requests. See `openbao-notes.md` |
| Infisical | Its audit log needs a paid licence |
| 1Password and other closed products | Open source only |
| A server on another machine, or Docker, as a requirement | The owner wants nothing extra to run on the PC. **Changed on 2026-12-23** (concept 2.0): connecting to a server that exists already is a goal, by choice; see `goals.md` |
| Approval on an admin web page | The owner wants a popup window |
| Windows toast notifications instead of an own corner window (concept 2.0 speaks of Windows notifications; what it wants from them, buttons included, fits into the own window) | An own window is always shown, can list several reads and needs no notification settings |
| Encrypted `.env` files (dotenvx) plus a wrapper script | Works as a stopgap, but there is no central store, no per-project rights, and the wrapper can be bypassed by reading the file |
| A standalone agent secret broker (see `related-projects.md`) | Young projects with their own encryption and storage, and none has backups |
