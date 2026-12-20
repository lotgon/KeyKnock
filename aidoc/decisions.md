# Decisions and rejected alternatives

Do not reopen these without a new fact. When a decision changes, edit the line and say why.

## Made

| Decision | Reason |
|---|---|
| OpenBao is the store | Open source (MPL-2.0), mature, checks rights per client, has versions of secrets, a web UI, snapshots, and an audit device that can veto a request |
| KeyKnock is a companion, not a store | Encryption and storage are the risky part; a widely reviewed project does it. KeyKnock adds only visibility and the owner's decision |
| Approval and recording through the `http` audit device | The only hook OpenBao has; it covers every client; a failed record means no secret |
| OpenBao runs as a child process of the tray app | One thing to start. If KeyKnock is not running, there is no store to read from |
| Static seal, key on the same PC (DPAPI) | The owner wants it to start by itself; protection from a local attacker is secondary |
| Groups by sensitivity (`production` asks, `infrastructure`, `home`), not by project | The owner did not want to see top-secret passwords while looking for an ordinary one. Projects are clients, not groups |
| One client per project, with a list of paths | Keeps the scope a `.env` file gave, without the copies |
| `kk import` reuses a value that is already stored | The owner's `.env` files overlap |
| `kk run` puts secrets into the environment and masks them in the output | Programs keep working as with `.env`; an AI agent that reads the output does not see the value |
| No command prints a secret | Nothing "leaks by convenience". The owner can see values in the OpenBao UI |
| 1-hour permissions are per client and in memory only | The owner asked for the two "for an hour" buttons; a restart must not leave permissions behind |
| Default answer time 60 s | A hold of 70 s was tested; longer was not |
| Name KeyKnock, public repository, MIT licence | The owner's choice |
| Tasks are GitHub issues; knowledge for the AI is in `aidoc/` | The owner starts a new chat with only an issue number |

## Changed on 2026-12-21 (not implemented yet, see issue 12)

The owner rejected two parts of the first design after seeing it explained. The code still works
the old way until issue 12 is done.

| Was | Becomes | Reason |
|---|---|---|
| Groups by sensitivity: `production`, `infrastructure`, `home` | Names by company and service: `<company>/<service>[-<role>]`; "ask the owner" is a property of a record or a name pattern | The owner thinks of a secret as "the Jira of that company", used from many projects |
| One client account per project, created by `kk import` | One default account; who read is shown by program and working folder; restricted clients only where the owner wants a short list (an AI agent) | Most secrets are not project specific; setting up fifteen projects for one Jira is nonsense. Visibility matters more than restriction |
| `keyknock.env` names a client | `keyknock.env` is a committed list of the variables a project may use, shared by the team; each person's KeyKnock resolves the names to their own credentials | The owner's requirement |

The mapping "variable → record" stays in the project file (`NAME=kk:company/service#field`), not
in the store: the file is shared by the team, the stores are personal, and the project decides
which account of a service it uses.

## Rejected

| Alternative | Why not |
|---|---|
| OpenBao Control Groups for approval | OpenBao froze completely in the demo and the cause was never found; no UI for approvals; no way to list pending requests. See `openbao-notes.md` |
| Infisical | Its audit log needs a paid licence |
| 1Password and other closed products | Open source only |
| A server on another machine, or Docker | The owner wants it on his own PC only, with nothing extra to run |
| Approval on an admin web page | The owner wants a popup window |
| Windows toast notifications instead of an own corner window | An own window is always shown, can list several reads and needs no notification settings |
| Encrypted `.env` files (dotenvx) plus a wrapper script | Works as a stopgap, but there is no central store, no per-project rights, and the wrapper can be bypassed by reading the file |
| A standalone agent secret broker (see `related-projects.md`) | Young projects with their own encryption and storage, and none has backups |
