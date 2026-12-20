# Moving projects from `.env` files to KeyKnock

You have many projects, each with its own `.env`. That gives every project its own scope, which is
good. But the same password sits in five files, nobody knows which copy is current, a changed
password has to be fixed in every one of them, and any program can read any file.

KeyKnock keeps the good part and removes the copies:

| | `.env` in every project | KeyKnock |
|---|---|---|
| Scope of a project | whatever is in its file | its own list: a client that may read only those secrets |
| A password used by 5 projects | 5 copies | stored once, 5 projects point to it |
| Changing that password | edit 5 files | `kk set` once |
| Who read it and when | unknown | corner window and history, per project |
| What is in the project folder | the values | `keyknock.env`: names and places, safe to commit |

## The idea in one picture

```
project-a/keyknock.env   JIRA_PASSWORD=kk:infrastructure/jira-password ─┐
                         GITLAB_TOKEN=kk:infrastructure/gitlab-token ───┼─▶ stored once
project-b/keyknock.env   GITLAB_TOKEN=kk:infrastructure/gitlab-token ───┘
                         DB_PASSWORD=kk:infrastructure/db-password

client project-a may read: jira-password, gitlab-token
client project-b may read: gitlab-token, db-password      ← the scopes overlap, the values do not repeat
```

A **group** (`production`, `infrastructure`, `home`) says how careful KeyKnock is: a group can ask you
on every read. A **client** is a project's name with its list of readable secrets. The overlap between
projects is simply the same secret appearing in two lists.

## Step by step

Do one project, check it, then the next. Nothing is deleted for you.

### 1. Import the first project

```powershell
kk import C:\work\project-a\.env --group infrastructure --as project-a
```

It asks for the owner password and prints what it did, without values:

```
  JIRA_URL: not a secret, kept as it is
  JIRA_USER: not a secret, kept as it is
  JIRA_PASSWORD: stored as infrastructure/jira-password
  GITLAB_TOKEN: stored as infrastructure/gitlab-token

Written C:\work\project-a\keyknock.env (no values inside, safe to commit).
```

- A line is treated as a secret when its name has a word like `PASSWORD`, `TOKEN`, `SECRET`, `KEY`,
  `PWD`, `PAT`. Everything else (URLs, user names, ports) stays in `keyknock.env` as plain text.
  Check the result: if a secret has an unusual name, store it with `kk set` and write
  `NAME=kk:group/name` into `keyknock.env` yourself.
- The client `project-a` is created and may read exactly the secrets of this file.
- Values encrypted by another tool (`encrypted:...`) are skipped: decrypt them with that tool first.

### 2. Import the next project: shared values are found for you

```powershell
kk import C:\work\project-b\.env --group infrastructure --as project-b
```

```
  GITLAB_URL: not a secret, kept as it is
  GITLAB_TOKEN: already stored as infrastructure/gitlab-token, shared
  DB_PASSWORD: stored as infrastructure/db-password
```

`kk import` compares each value with what is already stored. The same value is never stored twice:
the new project gets a pointer to the existing secret, whatever the variable is called there.

Two projects with the **same name but different values** (each has its own `DB_PASSWORD`): the
import stops, changes nothing and asks you to run it again with a folder for this project:

```powershell
kk import C:\work\project-c\.env --group infrastructure --as project-c --prefix project-c
```

which stores `infrastructure/project-c/db-password`.

### 3. Run the project through KeyKnock

```powershell
cd C:\work\project-a
kk run -- python report.py
kk run --why "weekly report" --only JIRA_PASSWORD -- python report.py
```

- The program gets the plain lines and the secrets as environment variables, exactly as it did
  with `.env` loaded.
- `--only` gives it just the named secrets; `--why` is shown in the question window and the history.
- Secret values in the program's output become `***`. Use `--no-mask` for a program that needs a
  real terminal.
- A corner window shows each read. For a group that asks, a question window appears and the program
  waits for your answer.

### 4. Remove the old file

When the project works through `kk run`, delete its `.env` yourself and **change the passwords that
were in it**: they have been lying in a plain file, possibly in backups and old copies. After that,
`kk set infrastructure/jira-password` once updates every project that uses it.

## Programs that read `.env` themselves

Many programs load `.env` at start (docker compose, dotenv libraries). Environment variables that
are already set win over the file in nearly all of them, so starting the program with `kk run`
works without code changes once the `.env` is gone. For a service that starts on its own (at boot,
from a scheduler), put `kk run -- <its command>` into its start command. A service that must start
while you are away cannot use a group that asks.

## An AI agent as a client

Give the agent its own client with a short list, and put sensitive secrets into a group that asks:

```powershell
kk client set agent --read infrastructure/logs-password,production/demo-server
```

Then every read by the agent is shown with the program it started and the reason it gave, and a
`production` read waits for your click: Deny, Allow once, this secret for 1 hour, or the whole group
for 1 hour. The 1-hour permissions are per client, live in memory only and can be cancelled from the
tray menu.

## Good habits

- One secret, one name. Name it by the system it opens (`infrastructure/jira-password`), not by the
  project that happened to import it first.
- Split by sensitivity, not by project: what would hurt goes to a group that asks.
- Keep `keyknock.env` in git. It is the documentation of what the project needs.
- `kk list` and `kk client list` show the whole picture without a single value.
