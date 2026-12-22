# KeyKnock: notes for the AI assistant

Read [aidoc/README.md](aidoc/README.md) before any work. It is the index of everything the owner
wants from this project and of how it is built.

Tasks live in GitHub issues of `lotgon/KeyKnock`. When the owner gives an issue number, read the
issue (`gh issue view <n> --repo lotgon/KeyKnock`), then the `aidoc` files it names, then the code.

Hard rules (details in [aidoc/working-rules.md](aidoc/working-rules.md)):

- This repository is public. Only the program goes here: no real passwords, addresses, server or
  project names of the owner, not in code, docs, issues, tests or commit messages.
- Build and test on made-up passwords only. Never touch the owner's real secrets unless they say so.
- Never press Allow or Deny in a KeyKnock window, and never type the owner password or the
  recovery phrase: these belong to the owner.
- No command, log or history line may ever print a secret value.
- Talk to the owner in Russian, briefly; technical terms stay in English. Everything in the
  repository is English only: program texts, code, comments, docs, issues, commit messages.
- Finish the work without asking: push the branch, open the pull request and merge it yourself once it is
  tested and reviewed. The owner makes only the big decisions. Update `aidoc/` in the same change when the design or the status changes.
