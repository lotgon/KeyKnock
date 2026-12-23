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
| C# on .NET 10, not Rust | Tray icon and windows come with .NET on Windows; C# is memory safe too; the size is almost all `bao.exe`; a rewrite would mean testing everything again. The need for an installed .NET is solved by the installer bringing it along. Look at it again if a Linux or macOS version is wanted (owner, 2026-12-22) |
| First release unsigned, then free signing by SignPath Foundation | It takes only projects that are already released. EV certificates no longer skip the SmartScreen warning, so paying for one brings little |
| A second, readable backup: plain text in a 7z archive that opens with the recovery phrase | The owner (2026-12-23): "we can make a mistake and corrupt the passwords while the tool is in development". A `.kkbackup` opens only with KeyKnock and OpenBao, so it does not protect from their mistakes. Plain text without a password would undo the protection of copied files. Made by 7-Zip and not by own code, for the same reason |
| Two secrets for the owner and never a third: the password for every day, the phrase for all backups | The first readable copy had a password of its own, and the owner refused it (2026-12-23). The price: 7-Zip slows a guess down much less than Argon2id, which five random words can take and a short password can not; and KeyKnock has to keep the phrase, encrypted with the store key. So a running KeyKnock could now also set a new owner password, but it holds every secret anyway |
| The tray menu has daily actions only; everything set up once (backups, password, phrase, start with Windows) is in the settings window | The owner asked for it (2026-12-23): backups do not belong in the main menu |
| A tray program started at logon, not a Windows service | A service has no desktop, so it can not show the windows that are the point of the product. Secrets are needed while the owner works at the PC. A service with its own account would hide the keys from the user's programs; it means two programs and administrator rights, so not now |
| One phrase of five random words brings everything back, a short password is for every day | "As in crypto" (owner, 2026-12-22): the owner writes the words down once, instead of a recovery key and a backup phrase. "The task is not to make it impossible but expensive": five of 957 words are about 50 bits, at 0.7 seconds and 256 MB of Argon2id for each guess (first 1 GB and 3 seconds; too slow for the owner). Argon2id from BouncyCastle, checked against the RFC vector; never our own cryptography |
| The owner password has at least 6 characters | The owner wants a simple one. Six random letters and digits are 2 billion variants, decades on one PC at 0.7 seconds each; a word or six digits are hours or days, and the windows say so. A PIN of digits was advised against. The password is only of use together with the files and the Windows password, and it does not open a backup |
| No TPM | The owner does not want to depend on a chip (2026-12-22). The owner password at every start does that work instead |
| Static seal, key locked with the phrase and the owner password; KeyKnock asks once after every start | Copied files must not open (owner, 2026-12-22). The price: after a restart nobody gets a secret until the owner has typed the password. Replaced the seal key under DPAPI alone, which started by itself |
| The owner may have no password at all, only the phrase | "I have too many passwords, I do not want to remember them" (2026-12-23), and a long random Windows password. DPAPI protects copied files as well as the Windows password does: a guess can be tried offline, so a short one or an empty one gives nothing, and the window says so. A password stays the default. Replaced a check box of the same day that only stopped the question at the start: the OpenBao page still wanted the password. The page logs in with a one-time link and not with a password in the clipboard. The price: programs of the same Windows user can get past the questions by reading KeyKnock's files |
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
| `kk import` reuses a value that is already stored | The owner's `.env` files overlap |
| `kk run` puts secrets into the environment and masks them in the output | Programs keep working as with `.env`; an AI agent that reads the output does not see the value |
| No command prints a secret | Nothing "leaks by convenience". The owner can see values in the OpenBao UI |
| 1-hour permissions are per account and in memory only | The owner asked for the two "for an hour" buttons; a restart must not leave permissions behind |
| Default answer time 60 s | A hold of 70 s was tested; longer was not |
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
| A server on another machine, or Docker | The owner wants it on his own PC only, with nothing extra to run |
| Approval on an admin web page | The owner wants a popup window |
| Windows toast notifications instead of an own corner window | An own window is always shown, can list several reads and needs no notification settings |
| Encrypted `.env` files (dotenvx) plus a wrapper script | Works as a stopgap, but there is no central store, no per-project rights, and the wrapper can be bypassed by reading the file |
| A standalone agent secret broker (see `related-projects.md`) | Young projects with their own encryption and storage, and none has backups |
