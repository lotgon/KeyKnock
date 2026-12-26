# aidoc: project knowledge for the AI assistant

These files are written for the AI that continues the work. Documentation for people is
`README.md` and `docs/`.

| File | What is in it | Read it when |
|---|---|---|
| [goals.md](goals.md) | What the owner wants, in the owner's order of importance; what is out of scope | always, first |
| [architecture.md](architecture.md) | How KeyKnock is built: processes, the audit hook, data folder, users and rights, code map, `kk` commands | before touching code |
| [rust.md](rust.md) | Details of the program and why they are so, what was tried, what is left for Linux and macOS | before any work in `rust/` or a new feature |
| [external.md](external.md) | An OpenBao that somebody else runs (issue 37, paused): the design, and what such a server answers | before issue 37 or 39 |
| [openbao-notes.md](openbao-notes.md) | Facts about OpenBao that were checked by experiment, and traps | before changing anything that talks to OpenBao |
| [decisions.md](decisions.md) | Decisions already made and the alternatives that were rejected, with reasons | before proposing a different approach |
| [status.md](status.md) | What works, what was verified and how, what was never verified, known defects, the list of issues | at the start of a task |
| [working-rules.md](working-rules.md) | Build, test, demo on made-up data, safety rules, git rules | before running anything |
| [related-projects.md](related-projects.md) | Similar tools, what to borrow from them, how to make the project findable | for features and publicity work |

## How to work on an issue

1. `gh issue view <n> --repo lotgon/KeyKnock`.
2. Read `goals.md` and the files the issue names.
3. Do only what the issue asks. A good idea outside it becomes a new issue, not extra code.
4. Verify on made-up data (see `working-rules.md`). Say plainly what was verified and what was not.
5. Update `status.md` (and other files here when the design changed) in the same commit.
6. Push the branch, open the pull request and merge it once it is tested and the comment of the Claude review is dealt with (see `working-rules.md`).

## Things that must stay true

- **No record, no secret.** A read that KeyKnock could not write to the history gives no value.
- **Every access is shown.** A corner window for each read of our own store, by any client, and for each read of a server that goes through KeyKnock.
- **The owner decides.** For groups that ask, nothing is given without the owner's click.
- **No values anywhere** except inside OpenBao and in the environment of the program that asked.
- **Open source only**, and KeyKnock with its store runs on the owner's own computer. A server is possible by choice, never needed ([external.md](external.md)).
