# Working rules: build, test, demo, safety, git

## Build and test

Needs the stable Rust. In `rust/`:

```
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```

GitHub runs the first two on Windows, Linux and macOS; all three have to pass before a merge. A test that starts `kk` needs
`Store::shared`: with `Store::new` the Keychain of macOS asks a user who is not there. On Windows `%USERPROFILE%\.cargo\bin` may be missing in PATH.

`KEYKNOCK_BAO` = the path of `bao.exe`; without it the tests with a real OpenBao only say SKIPPED (on GitHub they fail). The code for the other systems can be checked from
Windows: `cargo clippy --all-targets --target x86_64-unknown-linux-gnu --target-dir target/linux`, the same with `aarch64-apple-darwin`. Since the TLS library came in
(2026-12-24, aws-lc, partly C) this also needs a C compiler for that system; without one GitHub is the only check for Linux and macOS.

Files that older versions wrote (`rust/core/tests/exchange`) are never made again. When a format changes, put a new set beside them.

- `KEYKNOCK_TEST_KDBX=<file>` with the test `a_keepass_file_gives_back_what_it_got` keeps its file, with made-up values and the password `made up "пароль"`.
  Open it with a KeePass app after a change of `keepass_file.rs`: our own reader could repeat a mistake of our writer.
- Without `KEYKNOCK_BAO` the test against a real OpenBao is skipped: a green run then proves
  little. Always run with it before saying "tests pass".
- `bao.exe` is not in the repository. Download the Windows zip from the OpenBao releases and
  verify the GPG signature and the checksum before using it. Keep it outside the repository.
- The integration test uses random ports and a temporary data folder, and deletes it afterwards.
- `target/`, `*.env`, `*.log`, `*.key`, `*.snap` are git-ignored on purpose.

## Demo on made-up data

**How it works is tried without the owner, how it looks with them** (owner, 2026-12-25). Try functions by yourself, with a throwaway store and injected answers, also against
a throwaway server of your own with made-up logins. A server that somebody else runs is tried only with the owner. Give the owner only the windows to look at, as a step of its own, and say which of the two it is.

**No demo windows on the owner's screen without asking** (2026-12-23: they came up over a game). Look at the windows of the Rust version as picture files:
`egui_kittest` with the features `wgpu` and `snapshot` in a copy of the project draws them without a screen.

Never use the real data folder for a demo. Use a temporary folder and made-up values:

```powershell
$env:KEYKNOCK_DATA = "<temporary folder>\kkdemo"
$env:KEYKNOCK_BAO = "C:\path\to\bao.exe"
$env:KEYKNOCK_PHRASE = "<five made-up words>"   # demo and tests only
rust\target\release\kk.exe setup
rust\target\release\KeyKnock.exe   # start it in the background; it keeps running
```

Then, with the same `KEYKNOCK_DATA`: `kk set acme/jira-viewer#password` (pipe a made-up value),
`kk ask add acme/jira-admin`, a made-up `keyknock.env` in a temporary project folder, `kk vars`,
`kk run -- <program>`; `kk import <made-up .env> --to acme`. No client is needed.

- `cmd /c` from Git Bash: write `cmd //c`, otherwise Git Bash turns `/c` into a path and an
  interactive `cmd` starts and waits.

- The default ports are 8200, 8201, 8202. Only one KeyKnock can use them: before a new demo check
  that no `KeyKnock.exe` or `bao.exe` is left (`tasklist`), and ask the owner to close a running
  one from the tray menu, or stop a demo process you started yourself.
- Stop only processes you started, after checking what they are. Never stop the owner's real
  KeyKnock.
- After the first start the `secrets` mount needs a moment: retry a failed first write.
- A question window waits until it is answered. With `QuestionSeconds` in the `settings.json` of a demo store it closes by itself:
  the read is refused and the history gets `NoAnswer`.
- You cannot see the screen. A window "exists" (found by enumerating the windows of the process)
  is not the same as "the owner saw it". Say which of the two was checked.

## When the owner reports a problem

Read `keyknock.log` in the data folder first (`%USERPROFILE%\.keyknock`, or `KEYKNOCK_DATA` when set:
a terminal where a demo was dot-sourced keeps pointing at the demo store). Then `openbao-server.log`.
Every new code path that can fail writes to it (`log::info`, `log::warn`, `log::error`), never a value.

## Safety rules

- **Never press a button in the question window** and never answer it by any other means. The
  point of the product is that the owner decides. Tests may inject answers through
  the trait `Ui`.
- **Never type or ask for the owner password or the recovery phrase** of a real installation. The
  owner runs the first setup of the real store himself (the setup window of `KeyKnock.exe`, or
  `kk setup`).
- **Real secrets**: the owner keeps them in his own stores outside this repository. Do not read,
  move or import them until the owner says so, and then one project at a time.
- **No secret values** in the history, logs, console output, test names, commit messages, issues.
  A test that handles values checks that the history file does not contain them.
- **Public repository**: nothing that identifies the owner's servers, employer, projects or
  network. Examples use generic names (`project-a`, `jira.example.com`).
- Do not weaken a check to make a test pass. A read that cannot be recorded must stay refused.

## Git and GitHub

- Branch `main`. Commit author is the repository owner's GitHub identity already set in the local
  git config of this clone; do not change it.
- Commit messages in English, what and why; end with the `Co-Authored-By` line of the assistant.
- Commit locally when a piece of work is done and verified. Then push the branch, open the
  pull request and merge it, **without asking** (owner, 2026-12-22): the tests with `KEYKNOCK_BAO` pass and the diff
  was read once more. Nothing goes to `main` past a pull request, no force push. Ask the owner about big decisions only:
  what the product does, security trade-offs, money, publishing, and anything that touches the real store or the running KeyKnock.
- **Claude reviews every pull request** (`.github/workflows/claude-review.yml`, since 2026-12-24) and writes one comment for each push
  (GitHub secret `CLAUDE_CODE_OAUTH_TOKEN`, made with `kk new`, good for a year).
  Read the comment before merging: check every finding in the code, fix the real ones, answer the others in a comment. A finding is not an order.
  A red check "review" means that there was no proper review: do not merge then, nothing else stops it. Push finished work, not every step: each push is a review that uses up the limit. Drafts and forks get none.
- Issues, their comments and pull requests are public. Write them in English, without private
  details. Close an issue only when the owner agrees it is done.
- Do not create releases, tags, topics or repository settings changes unless the issue asks. A new version comes onto the owner's PC without a release (owner, 2026-12-29): take the installer that CI built
  for the pull request (`gh run download <run> --name installer`), compare its checksum, and start it when the owner is at the screen.

## Language

- The program, its texts, code comments, docs, issues and commit messages are English only.
  No Russian anywhere in the repository (owner's rule).

## Talking to the owner

- Russian, short, the result first. Technical terms in English.
- Say honestly what was verified and how, and what was not. "The test passes" and "the owner saw
  the window" are different statements.
- The owner often dictates by voice: when a word makes no sense, think what it sounds like.
- Do not invent requirements. What the owner did not ask for goes into an issue as a proposal.
