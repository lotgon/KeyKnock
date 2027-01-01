# For AI agents: how to use KeyKnock

`kk help` has the rules and the commands; an agent on a computer with KeyKnock needs only that. So the owner can say to an
agent that knows nothing about KeyKnock:

> Make a Claude token for reviews of pull requests with KeyKnock, save it as `claude/personal/oauthToken` and put it into the
> secrets of this repository. How: run `<folder of KeyKnock>/kk help`.

On a computer without KeyKnock give a link to this page instead. Every computer has a store of its own.

## Install KeyKnock, and move a project to it

For Windows 10 or 11. Is it there already? `kk status`, or `& "$env:ProgramFiles\KeyKnock\kk.exe" status`.

**Never:** type, choose or ask for the recovery phrase, also not in the chat; run `kk setup` yourself; press a button in a window of KeyKnock or of the
administrator prompt; print a value or a `.env` file; go around a refusal.

1. Download the installer and its checksum from the newest [release](https://github.com/lotgon/KeyKnock/releases) into a new empty folder, and compare them:

   ```powershell
   $ProgressPreference = "SilentlyContinue"     # its progress bar makes the download many times slower
   $release = Invoke-RestMethod https://api.github.com/repos/lotgon/KeyKnock/releases/latest
   $release.assets | ForEach-Object { Invoke-WebRequest $_.browser_download_url -OutFile $_.name -UseBasicParsing }
   $setup = Get-Item KeyKnock-Setup-*.exe
   (Get-FileHash $setup).Hash -eq (Get-Content "$setup.sha256").Split()[0]      # has to be True, otherwise stop
   ```

   There is no release? Tell the user; the [README](../README.md#install) says how to build it.
2. Tell the user that Windows now asks for an administrator, and that it names an unknown publisher because KeyKnock is not signed yet. Then:

   ```powershell
   $p = Start-Process $setup -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART","/LOG=`"$PWD\setup.log`"" -Wait -PassThru; $p.ExitCode
   ```

   0: installed, and KeyKnock starts. 7: nothing was changed, `setup.log` says why. When the user clicked No, stop.
3. KeyKnock shows its setup window. Tell the user: "Write down the five words of the recovery phrase on paper and type them in that window, not here."
   Ask whether they see it: from the terminal you can not know. Then wait for them, as long as it takes, in the background when your terminal has a time limit.
   No answer? Nothing is lost: stop, say what is still to do, and go on when they are back. This ends when the setup is done:

   ```powershell
   do { Start-Sleep 5; & "$env:ProgramFiles\KeyKnock\kk.exe" status | Out-Null } until ($LASTEXITCODE -eq 0)     # 1: not set up yet, or not running
   ```

   No window? `status` says whether KeyKnock runs and where its log is; tell the user what the log says. `Start-Process "$env:ProgramFiles\KeyKnock\KeyKnock.exe"`
   starts it again.

   A program that was open during the installation, your own app and its terminals too, does not know the command `kk` until it is started again. In PowerShell this
   line gives it to you at once, needed in each new shell of yours; tell the user to restart what they start the project from:

   ```powershell
   $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
   ```

   While `kk` waits for the user it says so on the error output, which Windows PowerShell shows in red as `NativeCommandError`. That is no failure: the exit code counts.
4. Move the project, in its folder. Ask the user for the company or person that its accounts belong to. `kk import .env --to <company or person> --why "<reason>"` writes
   `keyknock.env` with the names of the records, and stores the values without showing them; the user allows it in a window.
   Commands that start the project's programs become `kk run -- <program>`; in a start script put it before the program inside, so that people start the script as
   before. Write `kk` there, not the whole path. A script that reads `.env` itself (a loop with `set` in a `.bat`,
   `source .env`) would put the old values over those of KeyKnock: take that part out. Write into the project's `CLAUDE.md` or `AGENTS.md` that its secrets are
   in KeyKnock and that `kk help` says how to use them; make `AGENTS.md` when there is neither. The longer text below is for projects in which agents work
   with secrets a lot. More about it: [from-env-files.md](from-env-files.md).
5. `kk vars` has to show every variable as set up, and the project has to work through `kk run`. The first run asks the user in a window. Then run it once more while
   `.env` has another name (tell the user that this check may ask again): only then do the values surely come from KeyKnock. Give the file its name back whatever happens. It is deleted only when the user says so.
6. Remind the user of the backups: "Settings..." in the menu of the key icon, page Backups.

## A new token, for example for reviews on GitHub

```
kk new claude-token claude/personal/oauthToken --github <owner/repository> --why "reviews of pull requests"
```

1. A KeyKnock window at the lower right asks the owner, who may change the name of the record.
2. KeyKnock runs `claude setup-token` where nobody sees it. Claude's page opens in the browser, and the owner authorizes there
   with the account that the record is for.
3. KeyKnock saves the token in the store, and only then copies it into the GitHub Actions secret `CLAUDE_CODE_OAUTH_TOKEN`
   (another name: `--github-secret`). For that [GitHub CLI](https://cli.github.com) has to be logged in.
4. The command prints the name of the record and never the token. The field `copied_to` of the record says where
   KeyKnock has copied it.

Codex has no command that makes a token. `kk new codex-token codex/oauthToken` opens a window with a button for the page
of ChatGPT (workspaces of Business and Enterprise only) and a hidden field to paste into. `kk new token <record>` does the
same for the token of any other service.

A token that is stored already does not have to be made again; `kk help` has the command that copies it to GitHub. Do not
copy the login files of Claude Code or Codex (`auth.json`): they renew themselves, and a copy can end the login of the other one.

The workflow uses `${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}`. Let it run on `pull_request`. With `pull_request_target` and the
code of the pull request, anybody who opens one could take the token. An example is the
[workflow of this repository](../.github/workflows/claude-review.yml).

## Text for a project's instructions

Paste the block below into a project's `CLAUDE.md` or `AGENTS.md`, or into your global instructions
for all projects. It tells a coding agent how to use the project's secrets through KeyKnock without
ever seeing them.

```markdown
## Secrets: KeyKnock

- The variables this project may use are listed in `keyknock.env` in the project folder: names,
  where each comes from, and a comment on what it is for. There are no values in it. Do not
  describe variables anywhere else; point to that file.
- Run `kk vars` first to see the variables, whether each one is set up on this computer, and whether
  the owner is asked every time it is read.
- The first read of a record by your program asks the owner in a window, so the first run waits for
  the answer, a minute or much longer. Give a clear `--why`, and run it with a long time limit or in the background. When your time limit ends it, do not
  repeat it at once: tell the user that a KeyKnock window waits for them.
- Start every program that needs them as `kk run -- <program> [args]`. `kk run --why "<reason>" -- ...`
  shows your reason to the owner. `--only NAME,NAME` gives the program just those.
- A variable is put into the environment of the started program, not into your shell. `$NAME` on the
  `kk run` line itself is expanded by your shell before kk runs, so it is empty. Use a script, or
  quote it so that the program's own shell expands it: `kk run -- sh -c 'curl -u "$JIRA_USER:$JIRA_TOKEN" "$JIRA_URL/..."'`.
- Never try to read, print, copy or save a secret value, and do not look for KeyKnock's or OpenBao's
  files. The program's output shows `***` in place of the values; leave it that way.
- When `kk run` stops because `keyknock.env` sets a variable such as `PATH` or `NODE_OPTIONS`, tell the user. Add `--allow-env` only when they agree.
- `kk set <company/service#field> --from-env NAME --why "<reason>"` and `kk import` store secrets, `kk ask`
  and `kk client` change rules. The owner sees a window with the changes and allows or denies them; the
  command waits for the answer. Make related changes with one command, not with many windows.
- Say what a record is: `--about "<service, account, what it may do>"` with `kk set` and `kk new`, or `kk describe <record> "<text>"`. `kk describe` alone
  takes the comments of `keyknock.env` for the records that have none. Never write a secret value there.
  When it is for one address, note that too: `--site https://jira.example.com` with `kk set`, or `kk site <record>=<address> ...` for several with one question.
- Say what a secret lets a program do, in a few words: `--access "Read the issues of all projects"` with `kk set`, or `kk access <record>="<text>" ...` for several with
  one question. The user decides by it. One that gives everything begins with "Full": `"Full control: all projects and users"`. Write what the service itself shows for this
  token, and ask the user when you can not see it; do not guess.
- In a project of several people write these three into `keyknock.env`, above the variable: `# about: ...`, `# access: ...`, `# site: ...`. When `kk vars` or `kk run` says that
  the file has something new about a record, run `kk describe`: the user allows it in a window.
- The settings of KeyKnock can be prepared for the user too: `kk settings` shows them, `kk settings audit-log hsm <record>` sends the audit log to HSM,
  `kk settings backups <folder>` chooses the folder of the backups. Only when the user asked for it. The recovery phrase is never needed for that.
- A new token: `kk new claude-token <record> [--github owner/repository]`, only when the user asked for a new one. Never let
  the user paste a token into the chat.
- `ssh`, `git` and `scp` may log in with a key that lies in KeyKnock: the owner is asked for a login, and a server waits about two minutes for it. After "Permission denied"
  or "agent refused operation" tell the user that a KeyKnock window may have waited; do not repeat it at once and do not look for other keys. `kk ssh list` shows the names.
  The user reads your questions better with their own words: `kk access <record>="Servers of the web shop"` for a key, and `kk ssh name web.example.com="The web shop"` for a
  server where somebody has logged in through KeyKnock. Ask the user how they call it.
- `kk:acme/jira` is in the place this user has chosen, usually this computer; `kk:work@acme/jira` is on the server `work`. When
  kk says that a record is in another place, ask the user which one is meant; do not change `keyknock.env` on your own.
- When kk says a variable is missing, that the owner denied it or did not answer, or that the account
  may not read it: stop and tell the user what kk said. Do not work around it.
```

## Notes for the owner

- Every read by the agent shows a corner window with the program and the folder, and goes into the
  history with the reason the agent gave.
- To give an agent a shorter list than the default account has, make a restricted client and set it in
  the agent's environment:

  ```powershell
  kk client set agent --read acme/gitlab,acme/jira-viewer
  $env:KEYKNOCK_CLIENT = "agent"      # in the terminal or the launcher that starts the agent
  ```

- The first time an agent reads a record you are asked. "Always" is for this program (such as `claude.exe`, signed by
  Anthropic) and this record, in every project it works in; take it back under Settings > Permissions.
- Mark what must not be read without you: `kk ask add acme/jira-admin` or `kk ask add */prod-*`.
  Then every read waits until you click in the question window.
