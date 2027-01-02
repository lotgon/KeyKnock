# KeyKnock

**See who reads your passwords, and say yes or no.**

![Claude Code runs a command that needs a password, and KeyKnock asks the owner. First a Jira token: allowed, the script runs, and the token is shown as ***. Then the live database instead of test data: denied, nothing is started](docs/in-the-terminal.gif)

*Drawn, not recorded: the question window is larger and simpler than the real one, and all names are made up.*

KeyKnock is a small Windows tray app on top of [OpenBao](https://openbao.org), the open source secret store.
OpenBao keeps the secrets and checks the rights. KeyKnock makes every access visible on your own computer:

- **A small window in the corner** for every read: which secret, which program, from which folder, when. A click on a line shows all that is known about it.
- **A question window** when a program reads a secret for the first time: Deny, Allow once, for 1 hour, or always.
  A permission is for one program and one secret, and you can take it back. Secrets you mark as important ask every time.
- **Who really asks:** KeyKnock looks up the process, its parents and its signature (`kk < bash < claude.exe`,
  signed by Anthropic). A name that a program gives itself is shown only as what it says.
- **A history** of every request, with a filter. No values in it, ever.
- **An audit log outside the computer:** what happens in KeyKnock is also sent to a Telegram chat, the monitoring server HSM or a web address. Who gets hold of a secret here can not take back the message about it. Off until you switch it on.
- **One place instead of `.env` files.** A secret belongs to a service of a company (`acme/jira-viewer`),
  not to a project: the Jira that fifteen projects use is stored once. A project commits a
  `keyknock.env` that lists the variables it may use, with names and no values, the same for the whole
  team: each person's KeyKnock gives that person's own credentials.
- **`kk new claude-token <record> --github owner/repository`** makes a token, stores it and puts it into the secrets of a
  repository. You only authorize in the browser; nobody sees or copies the token.
- **SSH keys that no program gets:** KeyKnock is an SSH agent. `ssh`, `git` and `scp` log in with a key in the store, and the question shows the user and the server.
- **`kk run -- <program>`** starts a program with its secrets in the environment and replaces their
  values in its output with `***`.

> **Status: early.** It works on made-up data and has tests against a real OpenBao, but it is not
> audited, and the installer is not signed. Do not make it the only copy of your passwords.

## How it works

OpenBao, the store of the passwords, can be in two places. In both `kk` and KeyKnock run on your PC.

### OpenBao on this computer

![On the left what you see: a terminal, and KeyKnock's question. On the right what happens behind it: kk asks KeyKnock, KeyKnock looks into OpenBao, asks you, writes the history, and only then reads the value and gives it to kk. Before each read OpenBao asks the audit hook of KeyKnock. After a no the value is not read at all](docs/behind-the-question.gif)

### OpenBao on a server

![The same two screens. The OpenBao on this computer keeps only the login to the server. KeyKnock logs in there, asks you, reads the value over HTTPS, writes the history and gives the value to kk. After a no the server is not asked for the value](docs/behind-the-question-server.gif)

This works, but gets no new functions for now. It was tested with a server on another computer, not with one that somebody else runs.

- Which server is meant, stands before the `@`: `kk:work@acme/jira` is the record `acme/jira` on the server you called `work`. `my@` is this computer.
- It makes no difference whether you run the server or the administrator of your company does. KeyKnock only reads there. Who runs the server opens it after a restart
  (unseal), makes its backups and says what your login may read. When the server gives nothing, KeyKnock tells you why.
- On a server KeyKnock sees only what goes through `kk`: its audit hook is only in the OpenBao on this computer. Whoever has a login to the server can read there without
  KeyKnock's question. For one person on one computer the OpenBao on this computer is the safer place.

*The animations are drawn, not recorded; the question window is simpler than the real one, and all names are made up.*

The same as shorter animations: [docs/how-it-works.html](docs/how-it-works.html). GitHub shows only the source of this page, so download it and open it in a browser.

### Step by step

1. `kk run -- program` reads `keyknock.env` in the project folder. The file has names and places, no values, and lives in git.
2. `kk` asks KeyKnock for these secrets. It does not log in to OpenBao, the store on your own PC, itself. With the name of a server before an `@`
   the record comes from that server, which you have added in the settings under "Servers", and so does one without a place when you chose a server as the place by default there. KeyKnock only reads there, after the same question.
3. KeyKnock looks into OpenBao whether they are there, without reading a value, finds out which program asks, and asks you when this program has no permission for them.
4. Only then KeyKnock reads the values. OpenBao reports this read before it answers; KeyKnock writes the history, shows a corner window, and gives the values to `kk`.
5. The program starts with the values in its environment.
6. The program's output passes through `kk`, which replaces the values with `***`, also in base64, hex, URLs and JSON. So you, or the AI agent that ran the command, see the output without them. This is a courtesy, not a guarantee: see [What it does not do](#what-it-does-not-do).

OpenBao has an [HTTP audit device](https://openbao.org/docs/audit/http/): it reports every request
before running it and every answer before sending it, and it refuses the request when the report is
not accepted. KeyKnock is the only audit device of its OpenBao, so:

- a read that KeyKnock could not write to its history gives no secret;
- for a secret that asks, KeyKnock holds the report while the question window is open, and answers
  "no" unless you press Allow. This works for every client of that OpenBao, not only for `kk`. On a server of somebody else
  there is no such report: there KeyKnock itself asks you and writes the history, and sees only what goes through `kk`;
- while KeyKnock is closed, OpenBao is not running at all.

KeyKnock starts `bao.exe` itself, listens on `127.0.0.1` only, and keeps everything in
`%USERPROFILE%\.keyknock`, readable by you, Administrators and SYSTEM.

## What it does not do

- **It does not stop somebody who has administrator rights on your computer,** or a program that
  runs as you and goes looking for KeyKnock's own files. Its job is order and visibility: one place
  for secrets, least rights per project, and a trace of every read through the front door.
- It cannot control what a program does with a secret after it got it. Give each project only what
  it needs.
- The "why" in the question window, and the folder after "says it works in", are what the asking program says. Who asks and for which secret
  is what KeyKnock finds out itself.
- Output masking is a courtesy, not a guarantee. It hides the value, also as base64, hex, in a URL and in JSON, but not a part of it, not one that is turned
  round or encrypted, and not what the program writes into files or sends away.

## Privacy

KeyKnock sends nothing to anybody unless you ask it to. It has no telemetry and does not look for updates. It uses the network only for these:
the servers that you add in the settings, `kk new` (Claude's or ChatGPT's page in your browser, and GitHub when you name a repository), links that you open,
and the [audit log](#the-audit-log) when you switch it on.
Everything else goes through `127.0.0.1`, to the OpenBao on this computer. What a cloud drive does with a backup in its folder is up to that drive.

## Install

Needs Windows 10 or 11 (64 bit).

**With an AI agent.** Tell it:

> Install KeyKnock and move this project to it, as https://github.com/lotgon/KeyKnock/blob/main/docs/for-ai-agents.md says.

You click Yes in the administrator prompt of Windows, write down the recovery phrase in the window of KeyKnock, and later allow or deny
what KeyKnock asks. The agent does the rest and never sees the phrase or a value.

**By hand.**

1. Download `KeyKnock-Setup-<version>.exe` from the [releases](https://github.com/lotgon/KeyKnock/releases) and run it. OpenBao is in it. It is not signed yet, so Windows
   may warn about an unknown publisher; `Get-FileHash <file>` has to give the number in the `.sha256` file beside it.
2. KeyKnock starts and opens its setup window: write down the **recovery phrase**, five words, on paper and in a password manager you can open without this computer.
   It brings the whole store back from a backup. There is no password: KeyKnock opens by itself after you log in to Windows.
3. A key icon appears near the clock. Windows 11 may hide it: in Settings > Personalization > Taskbar > Other system tray icons, switch KeyKnock on (the setup window
   has a button for that page). Then open a new terminal: `kk` is in the `PATH`.

The programs go into `C:\Program Files\KeyKnock`, where only an administrator can replace them. A newer installer updates them; KeyKnock closes and starts
again by itself. Uninstalling leaves your store (`%USERPROFILE%\.keyknock`) and the backups where they are.

**From the sources**, with [Rust](https://rustup.rs): `git clone https://github.com/lotgon/KeyKnock; cd KeyKnock; cargo build --release --locked --manifest-path rust/Cargo.toml`.
Put `KeyKnock.exe` and `kk.exe` from `rust\target\release\` into one folder that stays, with `bao.exe` from the [releases of OpenBao](https://github.com/openbao/openbao/releases)
([verify the signature](https://openbao.org/docs/install/); KeyKnock is tested with 2.7.4), and start `KeyKnock.exe`. "Start KeyKnock with Windows" is in its settings.

## Use

```powershell
kk set acme/jira-viewer#password     # asks for the value, hidden; also #url, #user
kk set acme/gitlab                   # a secret with one value (field "value")
kk ask add acme/jira-admin           # this one asks you every time, not only the first; patterns work: */prod-*
kk describe acme/gitlab "GitLab: API token of the bot"   # what it is and what for; or --about with kk set
kk site acme/gitlab=https://gitlab.example.com      # the site it is for; or --site with kk set
kk access acme/gitlab="Read and write the code of all projects"      # what it lets a program do: the first line of the question
kk list                              # records, field names and descriptions, no values
```

In a project folder, `keyknock.env` lists every variable the project may use. Commit it: there are no
values in it, and the documentation and AI instructions of the project can point to it.

```ini
# Jira of Acme, read-only account: reports
JIRA_URL=kk:acme/jira-viewer#url
JIRA_TOKEN=kk:acme/jira-viewer#password
# Plain settings stay as they are
REPORT_DAYS=7
```

What a record is, what it gives and for which site can stand there too, once for the whole team. Everybody has their own token, and the same words about it:

```ini
# about: Jira of Acme, read-only account
# access: Read the issues of all projects
# site: https://jira.example.com
JIRA_TOKEN=kk:acme/jira-viewer#password
```

A new record gets these words with its value. When somebody changes them later, `kk vars` and `kk run` say so, and `kk describe` takes them over after your click.
An access that begins with "Full", such as "Full control: all projects and users", is shown in red.

```powershell
kk vars                                            # every variable: where from, set up here or missing
kk run --why "weekly report" -- python report.py   # the program gets the variables in its environment
```

- A record can also be on an OpenBao server that somebody else runs, once it is added under Settings > Servers:
  `kk:work@acme/jira` is the record `acme/jira` on the server you called `work`. Names without a place are read from this
  computer, or from the server you choose there, so a `keyknock.env` with such names suits everybody of a team. KeyKnock never
  takes a record from another place than the one that is meant; it only says where there is one of that name.
- A variable that has no record on this computer starts nothing: `kk run` lists what is missing with
  the `kk set` command for each. This is how a new team member learns what to enter.
  When there is a record of that name in another place, it says so instead, with the name to write.
- A `keyknock.env` that sets a variable which decides what code runs (`PATH`, `NODE_OPTIONS`, `LD_PRELOAD` and the like) starts nothing: the file may come from a
  stranger. `--allow-env NAME,NAME` lets those through that you name. The list has the usual ones and can not be complete: read the file of a stranger before you run it.
- The first time a program needs these secrets, one window asks about all of them. "Always" is remembered for this program;
  see and take back permissions under Settings > Permissions.
- Everything that runs through `kk` uses one account, `default`; the corner window and the history
  show the program that started it and the folder. For an AI agent you can make a restricted client
  with a short list: `kk client set agent --read acme/gitlab,acme/jira-viewer`, used with `--as agent`
  or `KEYKNOCK_CLIENT=agent` in the agent's environment.
- Adding or changing records, rules and clients needs no password: KeyKnock shows a window with the
  list of changes (names, never values) and makes them after you click Allow. `--why "<text>"` tells
  you there what it is for. No program has the right to write to the store itself.
- **Secrets** in the tray menu lists all records with what they give and their descriptions: who read each one last, how often, and which programs may read it without a question. No values there.
- There is deliberately no command that prints a secret. You can see values on the OpenBao page (tray
  menu), which opens without a login.

### SSH keys

![On the left what you see: a terminal, and KeyKnock's question. On the right what happens behind it: ssh connects to the server and gets a challenge, a number that is new every time. ssh has no key, so it asks KeyKnock to sign the challenge. KeyKnock asks you, reads the private key from OpenBao and signs. Only the signature goes to ssh and on to the server, which checks it with the public key. After a no the key is not even read](docs/behind-the-question-ssh.gif)

```powershell
kk ssh add $HOME\.ssh\id_ed25519 --to acme/web-ssh   # stores the key; one with a passphrase asks for it, hidden
kk ssh config                                        # once: leads ssh to KeyKnock, with lines at the beginning of ~/.ssh/config
ssh deploy@web.example.com                           # KeyKnock asks about a login to a server: web.example.com, as the user deploy
kk ssh name web.example.com="The web shop"           # your name for this server, or click "Give it a name..." in the question
kk access acme/web-ssh="Servers of the web shop"     # and words for the key
```

- Every connection has a challenge, a number that is new each time (in SSH it is the session id, which `ssh` and the server make together). KeyKnock signs it, and the server checks the signature with the public key.
  So `ssh` never gets the private key, and the signature is of no use for another login. "Always" is for this program, this key, this user and this server.
- Your name for a server belongs to the key that the server proves at every login, and lies in KeyKnock. Any program can write a name into `known_hosts`, but it can not
  make another server look like "The web shop".
- When a login has worked, delete the file with the private key and keep the `.pub` file beside it: `IdentityFile` finds the key by it. With `ssh -i`, name the `.pub` file.
- For a new key take Ed25519 (`ssh-keygen -t ed25519`). RSA keys work too, but the library for them has a known weakness: a program that may sign very often could learn something from the time it takes.
- Your other keys work on: what KeyKnock has no key for goes to the agent that ssh asked before (the ssh-agent of Windows, `SSH_AUTH_SOCK` elsewhere), without a question in KeyKnock.
  So you can move one key after another. When a key has moved, take it out of that agent (`ssh-add -d $HOME\.ssh\id_ed25519.pub`): there every program can use it without a question.
  Two exceptions: an agent that you start inside Git Bash, and one that your `~/.ssh/config` names with `IdentityAgent`. ssh does not ask them any more. KeyKnock can ask one other agent of your
  choice instead of the usual one: put its pipe or socket into `OtherSshAgent` in KeyKnock's `settings.json`.
- `kk ssh config` changes `~/.ssh/config` and prints what is new in it. The first time, the file as it was is copied to `config.before-keyknock` beside it; that copy is not replaced later.
- **SSH keys** in the menu of the key icon shows on one page which servers each key is for, when it was used there last, and which keys in `~/.ssh` are still files.
  "Who used them", or a click on a key or a server: when, for which server, which program, started by what, and what was denied. What is typed on the server KeyKnock can not see.
- It works for the `ssh` of Windows and of Git Bash, and for commits that git signs with an SSH key. PuTTY, WinSCP and FileZilla can not use it yet.
- A server usually waits two minutes for a login, so an answer after that comes too late: start `ssh` again.
- Through `ssh -A` nobody gets a signature with a key in KeyKnock: a program on another computer would be asking. KeyKnock learns this from OpenSSH 8.9 or newer (`ssh -V` shows yours).
  An older `ssh` tells neither this nor the server, so every login asks, can be allowed only once, and the window says why. Do not use `ssh -A` with one.

**Moving a project from `.env`, and working as a team:** [docs/from-env-files.md](docs/from-env-files.md).
**Text for an AI agent's instructions** (`CLAUDE.md`, `AGENTS.md`): [docs/for-ai-agents.md](docs/for-ai-agents.md).

## The audit log

Who gets into your computer can delete the history there. So KeyKnock can send every new line of it to another place at once: that is the audit log. Open **Settings...** in the menu
of the key icon, then **Audit log**. A first message has to arrive before anything is switched on.

The token of the bot or the access key of HSM is a record of KeyKnock like every other secret: choose it there, or add it on the same page with **Add a new one...**. When you change it later, KeyKnock takes the new one.
An AI agent can prepare all this for you: `kk settings audit-log hsm acme/hsm`, and `kk settings` shows whether the lines get there. You see in a window what would go where, and nothing changes before you allow it.
A key can note the site it is for. Then choosing it fills in the address too; when none is noted, KeyKnock notes the address of HSM after the first message has arrived there.

No secret value is ever sent. But the place learns the names of your secrets, programs, servers and folders, and what a program says it needs a secret for.

- **Telegram:** write `/newbot` to [@BotFather](https://t.me/BotFather), it gives you the token of a bot. Open your new bot, press Start, and give KeyKnock the token.
  It writes only about what you have to look at: refusals, errors, a backup that failed, permissions that last, changed secrets and settings.
  With a tick you get every line; without it a read that was allowed leaves no trace in the chat. A program that steals the token from your computer could delete the messages of the
  last two days in the chat, but not the notification you have already seen.
- **HSM** ([Hierarchical Sensor Monitoring](https://github.com/SoftFx/Hierarchical-Sensor-Monitoring), a server of your own): give KeyKnock its address and an access key of a product that can
  send data and add sensors, but not read. The folder `KeyKnock/<computer>` gets `History` (every line), `Changes` (only changed secrets, permissions that last, settings and rules), `Backup` (the size of the last one; an error when one failed or none was made for two days,
  also when KeyKnock does not run) and `Alive` (every five minutes). The rule that warns when `Alive` stops is there, but off: a computer sleeps at night. Whom HSM tells, you set there,
  and try it once: as of version 3.46.38 HSM sends nothing, and says nothing about it, for a product that is in no folder of HSM.
- **Web address:** KeyKnock posts every line as JSON, with a header of your choice. Let the place only take lines and never delete them: then this is the stronger one.

  ```json
  {"type": "history", "computer": "MY-PC", "time": "2027-01-15T10:02:11+01:00", "text": "2027-01-15 10:02:11 read, you allowed it: acme/jira | ...", "event": {"Kind": "Read", "Secret": "acme/jira", "...": "..."}}
  ```

  `type` is `hello` (the first message), `history`, `heartbeat`, or `alert` (the last backup is too old, or lines of the history disappeared). `event` is the line of `history.jsonl`. Answer with a status from 200 to 299.

  [VictoriaLogs](https://docs.victoriametrics.com/victorialogs/) takes the lines as they are, at the address
  `https://<server>/insert/jsonline?_msg_field=text&_time_field=time&_stream_fields=computer,type`.

While the place does not answer, programs get their secrets as before, and the lines wait. Then all of them follow in order; now and then one comes twice.
After three minutes the key icon turns orange.

**The heartbeat.** KeyKnock can not tell you that it does not run any more. Somebody else has to notice its silence: a "dead man's switch". Such services give you an address
that has to be asked for regularly, and warn you when that stops. Put it into the field "Heartbeat": KeyKnock asks for it every five minutes. Set the service to
some more, such as 15 minutes, and remember that it also warns when the computer is off. Without an address of its own the heartbeat goes to the web address, and with Telegram there is none. HSM has the sensor `Alive` instead.

A backup does not hold these settings: after a restore switch the audit log on again.

## Backups

Open **Settings...** in the menu of the key icon, then **Backups**, and choose a folder that survives this computer (a cloud drive, a network share).
Only the recovery phrase opens the backups. From then on:

- a backup is made every night, or after the next start when the PC was off;
- once a week KeyKnock restores the newest one into a temporary place and checks that every record is there;
- the icon turns orange when a backup failed or is older than two days.

The phrase goes through Argon2id with 256 MB of memory: under a second for you, but a thief who copied a backup pays it for every guess.
The files on the computer are encrypted for your Windows account, so copied files are as safe as your Windows password: it should be
long and random, not only a PIN. Programs that run under your Windows account are not kept out: KeyKnock shows and orders what they
read, it is not a wall against malware.

**A copy that opens without KeyKnock.** KeyKnock is young, so you may not want to depend on it alone. On the same page switch on the
readable copy: next to every backup KeyKnock then puts a KeePass file with all secrets, the companies as groups. It opens with
[KeePassXC](https://keepassxc.org/) or another KeePass app, and the same recovery phrase as its password: small letters, one space between the words.
Whoever opens it sees everything at once, without a question and without a line in the history. KeyKnock then keeps the phrase, encrypted, to make the file every night.

**On a new computer:** install as above, and in the first window choose **Restore from a backup...** (or close KeyKnock and run `kk restore <file>`).
You need the newest `.kkbackup` file and the phrase. `kk backup` makes a backup now, `kk status` shows the last one.

## Tests

```powershell
$env:KEYKNOCK_BAO = "C:\path\to\bao.exe"; cargo test --manifest-path rust/Cargo.toml
```

Without `KEYKNOCK_BAO` the tests that need a real OpenBao are skipped.

## License

[MIT](LICENSE). OpenBao is a separate project under MPL-2.0. KeyKnock is not affiliated with it.
