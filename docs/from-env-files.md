# Moving projects from `.env` files to KeyKnock

You have many projects, each with its own `.env`. The same Jira password sits in five files, nobody
knows which copy is current, a changed password has to be fixed in every one of them, and any program
can read any file.

KeyKnock stores each secret once, by the service it opens, and lets every project name what it uses:

| | `.env` in every project | KeyKnock |
|---|---|---|
| A password used by 5 projects | 5 copies | one record, 5 projects point to it |
| Changing that password | edit 5 files | `kk set` once |
| What a project may use | whatever is in its file | the variables listed in its `keyknock.env` |
| Who read it and when | unknown | corner window and history: program, folder, reason |
| What is in the project folder | the values | `keyknock.env`: names, no values, committed |
| A new team member | asks somebody for a copy of `.env` | `kk vars` shows what to enter |

## The idea in one picture

```
project-a/keyknock.env   JIRA_TOKEN=kk:acme/jira-viewer#password ──┐
                         GITLAB_TOKEN=kk:acme/gitlab ───────────────┼──▶ records, stored once:
project-b/keyknock.env   JIRA_TOKEN=kk:acme/jira-viewer#password ──┘      acme/jira-viewer  url, user, password
                         JIRA_ADMIN=kk:acme/jira-admin#password ──────▶   acme/jira-admin   password   (asks)
                                                                          acme/gitlab       value
```

- A **record** belongs to a service of a company or area: `<company>/<service>`, with a role when one
  service has several accounts (`acme/jira-viewer`, `acme/jira-admin`). Its **fields** are usually
  `url`, `user`, `password`; a secret with one value uses the field `value`, and the name needs no
  `#field` then.
- A **variable** of a project points to one field: `JIRA_TOKEN=kk:acme/jira-viewer#password`. The
  project decides which account of a service it uses.
- **Where** a record is, stands before an `@`, and only when it has to: `kk:work@acme/gitlab` is on the server `work`,
  `kk:my@acme/gitlab` on this computer. Without it the record is in the place by default, which each person chooses under
  Settings > Servers: this computer, or the server of the team.
- **Asking** is a rule on records, not on projects: `kk ask add acme/jira-admin`, or a pattern such as
  `kk ask add */prod-*`. Such a record is given only after your click. The rules are kept in OpenBao
  itself; every change of them waits for your click and shows in the corner window.
- **One account** (`default`) reads for everything that runs through `kk`. Projects are told apart in
  the corner window and the history by program and folder. Restricted clients exist for the cases
  where you want a short list, such as an AI agent (see below).

## Step by step

Do one project, check it, then the next. Nothing is deleted for you.

### 1. Import the first project

```powershell
cd C:\work\project-a
kk import .env --to acme
```

KeyKnock shows a window with all the new records; click Allow. `kk` then prints what it did, without values:

```
  JIRA_URL: not a secret, kept as it is
  JIRA_PASSWORD: stored as acme/jira-password
  GITLAB_TOKEN: stored as acme/gitlab-token

Written C:\work\project-a\keyknock.env, without secret values: look through it and commit it, it is the project's list of variables.
```

- `keyknock.env` gets the same lines, in the same order, with the same comments. Only the secret
  values are replaced by record names.
- A line is treated as a secret when its name has a word like `PASSWORD`, `TOKEN`, `SECRET`, `KEY`,
  `PWD`, `PAT`. Everything else (URLs, user names, ports) stays as plain text. Check the result: if a
  secret has an unusual name, store it with `kk set` and write `NAME=kk:company/service#field` yourself.
- A value with several lines (a private key) or with escaped quotes stops the import, and nothing is changed. Store it
  through a pipe, `Get-Content key.pem -Raw | kk set acme/deploy-key`, take it out of `.env` and import the rest.
- Comments are copied, because they explain the variables. A secret of the same file in a comment, or a line with a secret that is
  switched off (`# OLD_TOKEN=...`), becomes `<secret>`. Look through the comments before you commit the file all the same.
- The import names each record after its variable (`acme/jira-password`). Tidy up where you like: store
  the value under a better name (`kk set acme/jira-viewer#password`), change the line in
  `keyknock.env`, and delete the old record on the OpenBao page.
- Values encrypted by another tool (`encrypted:...`) are skipped. Move each one with that tool's own
  "run with the secrets in the environment" command, so the value is never shown:
  `dotenvx run -f secrets.env -- kk set acme/jira-viewer#password --from-env JIRA_PASSWORD`. Many at once, with one
  question: write their lines into `keyknock.env` first, then `... -- kk set --from-env JIRA_PASSWORD,GITLAB_TOKEN`.

### 2. Import the next project: shared values are found for you

```powershell
cd C:\work\project-b
kk import .env --to acme
```

```
  GITLAB_URL: not a secret, kept as it is
  GITLAB_TOKEN: already stored as acme/gitlab-token#value, shared
  DB_PASSWORD: stored as acme/db-password
```

`kk import` compares each value with what is already stored. The same value is never stored twice:
the project gets a pointer to the existing record, whatever the variable is called there.

Two projects with the **same name but different values** (each has its own `DB_PASSWORD`): the
import stops, changes nothing and asks you to run it again with a longer name, for example
`--to acme/project-c`, which stores `acme/project-c/db-password`.

### 3. Check and run

```powershell
kk vars
kk run -- python report.py
kk run --why "weekly report" --only JIRA_PASSWORD -- python report.py
```

- `kk vars` lists every variable: the record it comes from, set up on this computer or missing,
  asks every time or not, and its comment. Never a value.
- `kk run` checks all variables first. When one is missing it starts nothing and prints the
  `kk set` command for each missing one.
- The program gets the plain lines and the secrets as environment variables, exactly as it did with
  `.env` loaded. Each record is read once per run, however many variables come from it.
- `--only` gives it just the named variables; `--why` is shown in the question window and the history.
- Secret values in the program's output become `***`. Use `--no-mask` for a program that needs a
  real terminal.

### 4. Remove the old file

When the project works through `kk run`, delete its `.env` yourself and **change the passwords that
were in it**: they have been lying in a plain file, possibly in backups and old copies. After that,
one `kk set` updates every project that uses the record.

## Working as a team

`keyknock.env` is committed and the same for everybody. Each person's own KeyKnock holds that person's
own credentials under the same record names.

1. **Agree on the record names** once, for example `<company>/<service>-<role>`: `acme/jira-viewer`,
   `acme/jira-admin`, `acme/gitlab`. A record name says which account of which service, never whose.
   Write no place (`work@`) into it: one has the records on this computer, another on the server of the team, and each calls
   that server as they like.
2. **Commit `keyknock.env`** with a comment above each variable: what it is for and which account to
   ask for. It is the one place where the project's variables are listed: the README, the docs and
   the AI instructions of the project point to it instead of listing variables of their own.
3. **Say what each record is** in the same file, so that people and agents read the same words everywhere:

   ```ini
   # about: Jira of Acme, read-only account
   # access: Read the issues of all projects
   # site: https://jira.example.com
   JIRA_TOKEN=kk:acme/jira-viewer#password
   ```

   `kk set` writes them beside the new record. After a change in the file, `kk vars` and `kk run` say that there is something new, and
   `kk describe` takes it over: each person sees the old and the new words in a KeyKnock window and allows it. Two projects that say different
   things about one record would change it back and forth, so agree on the words like on the names. Everybody sees these words: `kk` does not take over
   a line with something like `API_TOKEN=...` and a value in it.
4. A new team member clones the project and runs `kk vars` (or just `kk run`): it lists what is
   missing on their computer and the `kk set` command for each.

## Programs that read `.env` themselves

Many programs load `.env` at start (docker compose, dotenv libraries). Environment variables that
are already set win over the file in nearly all of them, so starting the program with `kk run`
works without code changes once the `.env` is gone. A script that loads it by hand (a loop with `set` in a `.bat`, `source .env`) does the opposite and puts
the old values over the new ones: take that part out. For a service that starts on its own (at boot,
from a scheduler), put `kk run -- <its command>` into its start command. A service that must start
while you are away needs "Always allow" at its first run with you there, and cannot use a record that asks every time.

## An AI agent

Give the agent the instructions in [for-ai-agents.md](for-ai-agents.md). By default it reads through
the `default` account like everything else, and every read shows the program, the folder and the
reason it gave. For a shorter list, make it a client of its own:

```powershell
kk client set agent --read acme/gitlab,acme/jira-viewer
$env:KEYKNOCK_CLIENT = "agent"      # in the environment the agent runs in; or kk run --as agent
```

The first read of a record by a program waits for your click: Deny, Allow once, for 1 hour, or always. A record with an
ask rule waits every time: Deny, Allow once, this record for 1 hour, or everything of that company (`acme/*`) for 1 hour.
A permission is for one program; the list is under Settings > Permissions, where you can take each one back.
The 1-hour ones end when KeyKnock is closed.

## Good habits

- One secret, one record. Name it by the service and account it opens, not by the project that
  happened to import it first.
- Mark what would hurt: `kk ask add` for admin and production accounts.
- `kk list` and `kk vars` show the whole picture without a single value.
