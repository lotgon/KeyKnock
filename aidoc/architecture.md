# Architecture

## Processes

```
program ──kk run──▶ OpenBao (bao.exe, 127.0.0.1:8200) ──audit record──▶ KeyKnock.exe (127.0.0.1:8202)
                        ▲          child process of KeyKnock                 │ tray, windows, history
                        └──────────────── 200 = go on, other = refuse ───────┘
```

- **`KeyKnock.exe`**: WinForms tray app, .NET 10. Starts `bao.exe` as a child inside a Windows job
  object (kill on close), restarts it with backoff when it dies. Hosts a Kestrel endpoint for the
  audit device. Shows the corner window, the question window, the history window.
- **`bao.exe`**: unmodified OpenBao (tested with 2.7.4). Not bundled; the user downloads it.
- **`kk.exe`**: command line client. Talks to OpenBao over HTTP like any other client.
- **`KeyKnock.Core`**: shared library used by both.

While KeyKnock is closed, OpenBao is not running, so nothing can be read.

## The audit hook: the centre of the design

OpenBao's `http` audit device POSTs a record to KeyKnock twice per request: `type=request` before
the request runs, `type=response` before the answer is sent. KeyKnock is the only audit device,
and OpenBao refuses a request when no audit device accepted the record. So:

| Stage | What KeyKnock does | Effect |
|---|---|---|
| `request`, a read of `<group>/data/...` in a group that asks, by somebody other than the owner | checks the 1-hour permissions; otherwise writes `Ask` to the history, shows the question window and **holds the HTTP answer**; then answers 200 (allowed) or 403 | the owner decides before the value leaves OpenBao; works for every client, not only `kk` |
| `response` | turns the record into an `AccessEvent`, writes it to the history file (flushed to disk), shows the corner window, answers 200 | no record, no secret: an exception here is a 500, and OpenBao then refuses the request |

Details that matter (`KeyKnockHost.cs`):

- The hook checks the header `X-KeyKnock-Hook` against a secret generated at every start and
  passed to `bao.exe` in the environment: only the OpenBao that KeyKnock started can report.
- Decisions are cached by `request.id`, because OpenBao may send the records of one request more
  than once. The error `response` record of a refused request is skipped (the refusal is already
  in the history).
- 1-hour permissions live in memory only, keyed `client|group/name` or `client|group/*`. They are
  per client, vanish when KeyKnock exits, and can be cancelled from the tray menu.
- `GET /refusal/{client}/{group}/{name}` returns `Denied` or `NoAnswer` for 15 seconds after a
  refusal. `kk` uses it to print a clear message, because OpenBao itself only says
  "internal error" (HTTP 500).
- The owner (user `owner`) is never asked. A request OpenBao refuses by itself (no rights, bad
  token) never opens a question.
- The program name comes from the header `X-KeyKnock-Program` when the client sends it, otherwise
  from the process that owns the client's TCP port (`CallerProgram.cs`). The reason comes from
  `X-KeyKnock-Why`. Both headers are enabled for auditing at setup.

## Data folder

`%USERPROFILE%\.keyknock`, or the folder in `KEYKNOCK_DATA`. Access rights: the user,
Administrators, SYSTEM.

| Path | What |
|---|---|
| `settings.json` | port (8200), hook port (port + 2), language, path of `bao.exe`, answer time in seconds (60), groups |
| `clients.json` | client name → list of secret paths it may read |
| `keys\seal.bin`, `keys\tray.bin`, `keys\client-<name>.bin` | seal key, password of the tray user, password of each client; encrypted with DPAPI for the Windows user |
| `history.jsonl` | one JSON line per event: Time, Kind, Who, Secret, Program, Why, Until. Never a value |
| `openbao.hcl`, the raft data folder, `openbao-server.log` | OpenBao's own files. The config has no keys in it |

The owner password is stored nowhere. `kk` asks for it (hidden input) when secrets or clients
change; `KEYKNOCK_OWNER_PASSWORD` exists for scripts and tests only.

## OpenBao setup (`Setup.cs`, done by `kk setup`)

- Single node raft storage, listener on 127.0.0.1, UI on, `seal "static"` with the key from the
  environment (so it unseals by itself after a restart).
- `sys/init` with one recovery share: the recovery key is shown once and never stored.
- Groups are kv v2 mounts. Default: `production` (asks), `infrastructure`, `home`.
- Users (auth method userpass): `owner` (policy `keyknock-owner`: everything), `keyknock` (the
  tray, policy `keyknock-tray`: read the raft snapshot), one user and one policy `client-<name>`
  per client with `read` on `<group>/data/<path>` for each listed path (`*` allowed at the end).
- The root token is revoked at the end of setup.

## Code map

| File | Responsibility |
|---|---|
| `src/KeyKnock.Core/Settings.cs` | `Settings`, `Group`, `DataFolder` (paths, ACL, DPAPI secrets) |
| `src/KeyKnock.Core/BaoServer.cs` | writes `openbao.hcl`, runs and restarts `bao.exe` |
| `src/KeyKnock.Core/BaoClient.cs` | small HTTP client for OpenBao; timeout 5 minutes because a read can wait for the owner |
| `src/KeyKnock.Core/KeyKnockHost.cs` | the audit hook, questions, 1-hour permissions |
| `src/KeyKnock.Core/AccessEvent.cs` | audit record → `AccessEvent`; `AccessKind`: Read, NotFound, Ask, Allowed, AllowedByGrant, Denied, NoAnswer, Refused, Write, Delete, LoginFailed, Admin |
| `src/KeyKnock.Core/History.cs` | append and read `history.jsonl` |
| `src/KeyKnock.Core/Setup.cs` | first setup, clients, secrets, `SecretRef` (`group/path#field`, default field `value`) |
| `src/KeyKnock.Core/EnvFile.cs` | `.env` parsing, "looks like a secret" rule, `OutputMask` |
| `src/KeyKnock.Core/CallerProgram.cs` | process name by local TCP port |
| `src/KeyKnock/Program.cs` | tray icon and menu: History, OpenBao page, Cancel the 1-hour permissions, Start with Windows, Exit |
| `src/KeyKnock/Windows.cs` | texts (English, Russian), `CornerForm`, `AskForm`, `HistoryForm` |
| `src/kk/Program.cs` | the `kk` commands |
| `tests/KeyKnock.Tests/Tests.cs` | unit tests and one test against a real OpenBao |

## `kk` commands

`setup [--bao <path>] [--port <n>]`, `status`, `set <group/name[#field]>` (hidden input or a
pipe), `list`, `client set <name> --read <paths>`, `client list`, `client remove <name>`,
`import <.env> --group <g> --as <client> [--prefix <folder>] [--out <file>]`,
`run [--as <client>] [--why <text>] [--only <NAMES>] [--file <file>] [--no-mask] -- <program>`.

Exit codes: 2 wrong usage, 3 KeyKnock or OpenBao not available, 5 refused, denied or no answer;
`kk run` otherwise returns the program's own exit code. There is deliberately no command that
prints a secret.

`keyknock.env` in a project folder: `KEYKNOCK_CLIENT=<name>`, plain lines as they are, secrets as
`NAME=kk:group/path[#field]`. `kk import` stores a value once: a value that is already in the
store is reused whatever project brought it. The guide for people is `docs/from-env-files.md`.

## Windows

- **Corner window**: bottom right, topmost, never takes focus, up to 5 rows, hides after 10 s or
  on click. Colours: green read/allowed, amber ask/change, red denied/refused.
- **Question window**: centre, topmost, countdown; buttons Deny (default), Allow once, This secret
  for 1 hour, All of the group for 1 hour. No click within the answer time = no answer = refused.
- **History window**: newest first, with a text filter.
- Language: English or Russian, from `settings.json` or the Windows UI language.
