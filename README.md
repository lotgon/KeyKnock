# KeyKnock

**See who reads your passwords, and say yes or no.**

KeyKnock is a small Windows tray app on top of [OpenBao](https://openbao.org), the open source secret store.
OpenBao keeps the secrets and checks the rights. KeyKnock makes every access visible on your own computer:

- **A small window in the corner** for every read: which project, which secret, which program, when.
- **A question window** for the secrets you mark as important: Deny, Allow once, Allow this secret for
  1 hour, Allow the whole group for 1 hour.
- **A history** of every request, with a filter. No values in it, ever.
- **One place instead of `.env` files.** A project keeps a `keyknock.env` with names and places, no
  values. A password used by five projects is stored once, and each project may read only its own list.
- **`kk run -- <program>`** starts a program with its secrets in the environment and replaces their
  values in its output with `***`.

> **Status: early.** It works on made-up data and has tests against a real OpenBao, but it is not
> audited and has no release yet. Automatic backups are not written yet. Do not make it the only
> copy of your passwords.

## How it works

![How KeyKnock works: a project keeps names, kk run asks OpenBao for the values, OpenBao asks KeyKnock first](docs/how-it-works.svg)

1. `kk run -- program` reads `keyknock.env` in the project folder. The file has names and places, no values, and lives in git.
2. For every secret it asks OpenBao, the store on your own PC.
3. OpenBao asks KeyKnock before it answers. KeyKnock shows a corner window, asks you when the secret is marked so, and writes the history.
4. Only then the value goes back.
5. The program starts with the values in its environment.
6. The program's output passes through `kk`, which replaces the exact values with `***`. So you, or the AI agent that ran the command, see the output without them. This is a courtesy, not a guarantee: see [What it does not do](#what-it-does-not-do).

OpenBao has an [HTTP audit device](https://openbao.org/docs/audit/http/): it reports every request
before running it and every answer before sending it, and it refuses the request when the report is
not accepted. KeyKnock is the only audit device of its OpenBao, so:

- a read that KeyKnock could not write to its history gives no secret;
- for a group that asks, KeyKnock holds the report while the question window is open, and answers
  "no" unless you press Allow. This works for every client of that OpenBao, not only for `kk`;
- while KeyKnock is closed, OpenBao is not running at all.

KeyKnock starts `bao.exe` itself, listens on `127.0.0.1` only, and keeps everything in
`%USERPROFILE%\.keyknock`, readable by you, Administrators and SYSTEM.

## What it does not do

- **It does not stop somebody who has administrator rights on your computer,** or a program that
  runs as you and goes looking for KeyKnock's own files. Its job is order and visibility: one place
  for secrets, least rights per project, and a trace of every read through the front door.
- It cannot control what a program does with a secret after it got it. Give each project only what
  it needs.
- The "why" in the question window is what the asking program says. Who asks and for which secret
  comes from OpenBao.
- Output masking hides the exact value only, not an encoded form of it.

## Install

Needs Windows 10 or 11 and the [.NET 10 SDK](https://dotnet.microsoft.com/download) to build.

1. Download OpenBao for Windows from its [releases](https://github.com/openbao/openbao/releases)
   and [verify the signature](https://openbao.org/docs/install/). KeyKnock is tested with 2.7.4.
2. Build:
   ```powershell
   git clone https://github.com/lotgon/KeyKnock; cd KeyKnock
   dotnet publish src/kk -c Release -o publish; dotnet publish src/KeyKnock -c Release -o publish
   ```
3. Put `bao.exe` into `publish\`, then run the first setup. It asks you for an owner password and
   shows a recovery key once: write it down and keep it away from the computer.
   ```powershell
   publish\kk.exe setup
   ```
4. Start `publish\KeyKnock.exe`. A key icon appears near the clock; "Start with Windows" is in its menu.

## Use

```powershell
kk set infrastructure/jira-password                # asks for the value, hidden
kk client set my-project --read infrastructure/jira-password,infrastructure/logs/*
kk run --why "weekly report" -- python report.py   # in a folder with keyknock.env
kk list                                            # names, no values
```

`keyknock.env` in the project folder (safe to commit, there are no values in it):

```ini
KEYKNOCK_CLIENT=my-project
JIRA_URL=https://jira.example.com
JIRA_PASSWORD=kk:infrastructure/jira-password
```

**Moving a project from `.env`:** [docs/from-env-files.md](docs/from-env-files.md).

Groups come from `%USERPROFILE%\.keyknock\settings.json`. By default there are three: `production`
(the owner is asked on every read), `infrastructure` and `home` (given at once, shown and recorded).
The owner password is asked whenever secrets or clients are changed. There is deliberately no
command that prints a secret; the owner can see values on the OpenBao page (tray menu).

## Tests

```powershell
$env:KEYKNOCK_BAO = "C:\path\to\bao.exe"; dotnet test
```

Without `KEYKNOCK_BAO` the tests that need a real OpenBao are skipped.

## License

[MIT](LICENSE). OpenBao is a separate project under MPL-2.0. KeyKnock is not affiliated with it.
