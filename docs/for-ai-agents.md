# Text for an AI agent's instructions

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
