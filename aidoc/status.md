# Status

Last updated: 2026-12-21. Update this file in the same commit as the work.

## Works

| Feature | How it was verified |
|---|---|
| `kk setup`: store, groups, users, policies, recovery key, root token revoked | test against a real OpenBao 2.7.4; manual run on made-up data (data folder rights checked, no key in the config) |
| Every read is recorded and published as an event | test; manual run (history lines carry who, secret, program, reason) |
| A client without rights is refused, recorded as `Refused`, and the owner is not asked | test; manual run |
| Question for a group that asks: no answer, Deny, Allow once | test (answers injected); manual run for "no answer" |
| "This secret for 1 hour", "All of the group for 1 hour", cancel | test (answers injected) |
| The owner is not asked | test |
| `kk import` of two made-up projects with a shared token: stored once, second project gets a pointer | manual run |
| `kk run`: exit code passed through, values masked in stdout and stderr, `--only`, refusal with exit code 5 | manual run; unit tests for `OutputMask` |
| No value in the history file | test and manual run |
| OpenBao keeps working after refused questions | test; 5 minutes of health checks and reads after an unanswered question |
| Corner window | seen by the owner on 2026-12-21 (demo on made-up data); at the owner's wish it is now semi-transparent (opacity 0.75) |
| Backup and restore of a raft snapshot | by hand only, with OpenBao directly (not KeyKnock code) |

`dotnet test` with `KEYKNOCK_BAO` set: 29 tests pass.

## Never verified

- **Nobody has clicked a button in the question window.** The window was on screen (found by
  enumerating windows: visible, topmost, foreground, centre) three times and ran out each time.
- The question window, the history window, the tray menu items, "Start with Windows" (issue 2
  was paused by the owner after the corner window; it resumes after issue 12).
- A question that waits longer than 70 seconds.
- A long run (days), sleep and wake of the PC, several questions at once from different clients.
- OpenBao versions other than 2.7.4.

## Known defects

- `kk set` of a new secret writes a `NotFound` line by `owner` before the `Write` line.
- `kk` may crash with an unhandled exception when OpenBao does not answer.
- Output masking hides the exact value only.

## Not written yet

Backups, restore, forwarding of the history, alerts, the secrets overview window, a release.
The README says so in its status note; keep that note true.

## Repository state

- Code and the guide for `.env` files are committed. Check `git status -sb`: at the time of
  writing `main` was ahead of `origin/main` and waiting for the owner's `git push`.
- No release, no tags, no topics, no CI.

## Issues

Suggested order: 1, then **12** (it changes names, clients and the project file, so do it before
the owner's live check and before anything is documented further), then 2 and 3, then
4 → 5 → 6, then 11 when the owner says go. 7, 8, 9, 10 are independent of the backup work;
10 needs 9.

**The design in `architecture.md` and the guide in `docs/` describe the code as it is now**
(groups by sensitivity, one client per project). The owner changed that: see the section
"Changed on 2026-12-21" in `decisions.md` and issue 12.

| # | Issue | Needs |
|---|---|---|
| [1](https://github.com/lotgon/KeyKnock/issues/1) | Make the project findable: topics and README opening | code pushed |
| [2](https://github.com/lotgon/KeyKnock/issues/2) | Live check of the windows by the owner | |
| [3](https://github.com/lotgon/KeyKnock/issues/3) | Small defects: `kk set` history line, `kk` timeouts, how long a question may wait | |
| [4](https://github.com/lotgon/KeyKnock/issues/4) | Nightly backup with status in the tray | |
| [5](https://github.com/lotgon/KeyKnock/issues/5) | Restore command and weekly restore check | 4 |
| [6](https://github.com/lotgon/KeyKnock/issues/6) | Copy of the history outside the PC, heartbeat, alerts | 4 for the backup alerts |
| [7](https://github.com/lotgon/KeyKnock/issues/7) | Secrets overview window | |
| [8](https://github.com/lotgon/KeyKnock/issues/8) | `kk run`: mask encoded forms, refuse dangerous variables | |
| [9](https://github.com/lotgon/KeyKnock/issues/9) | First release: screenshots, zip, build from a tag | 2, 4, 5 |
| [10](https://github.com/lotgon/KeyKnock/issues/10) | Announcement drafts for the owner to publish | 9 |
| [11](https://github.com/lotgon/KeyKnock/issues/11) | First real use: setup by the owner, moving projects from `.env` | 2, 4, 5, 12 and the owner's "go" |
| [12](https://github.com/lotgon/KeyKnock/issues/12) | Secrets by company and service, shared project file, one default account | |
