# For AI agents: how to use KeyKnock

`kk help` has the rules and the commands; an agent on a computer with KeyKnock needs only that. So the owner can say to an
agent that knows nothing about KeyKnock:

> Make a Claude token for reviews of pull requests with KeyKnock, save it as `claude/personal/oauthToken` and put it into the
> secrets of this repository. How: run `<folder of KeyKnock>/kk help`.

On a computer without KeyKnock give a link to this page instead. KeyKnock has to be installed there first (see the
[README](../README.md)), and every computer has a store of its own.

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
- `kk set <company/service#field> --from-env NAME --why "<reason>"` and `kk import` store secrets, `kk ask`
  and `kk client` change rules. The owner sees a window with the changes and allows or denies them; the
  command waits for the answer. Make related changes with one command, not with many windows.
- Say what a record is: `--about "<service, account, what it may do>"` with `kk set` and `kk new`, or `kk describe <record> "<text>"`. `kk describe` alone
  takes the comments of `keyknock.env` for the records that have none. Never write a secret value there.
- A new token: `kk new claude-token <record> [--github owner/repository]`, only when the user asked for a new one. Never let
  the user paste a token into the chat.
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
