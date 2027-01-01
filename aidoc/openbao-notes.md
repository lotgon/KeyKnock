# OpenBao: checked facts and traps

Everything here was checked by experiment with OpenBao 2.7.4 on Windows (and partly in Docker),
unless a line says otherwise. Check again when the OpenBao version changes.

## The `http` audit device

- Declared in the config file: `audit "http" "<name>" { options { uri = ..., headers = <JSON> } }`.
  Header values may be `env://NAME` or `file://path`.
- It sends a `type=request` record before running a request and a `type=response` record before
  sending the answer. Several records can come in one POST, one JSON per line.
- Records hold no secret values (they are HMAC'd). Useful fields: `type`, `error`,
  `auth.display_name` (`userpass-<name>`, `token-<name>`, `root`), `request.id`, `request.path`,
  `request.operation`, `request.headers`, `request.remote_port`, `response.data`.
- Request headers appear in records only after
  `POST sys/config/auditing/request-headers/<Name>` with `{"hmac": false}`.
- **When it is the only audit device and the hook does not answer 200, OpenBao answers the client
  with HTTP 500 and gives nothing.** Checked for: hook closed (connection refused), hook answers
  non-200.
- **The hook may hold the `request` record.** Held for 70 seconds: the read then returned 200 with
  the value. A second read by another client during the hold took 6 ms: nothing else is blocked.
  Held for 115 seconds with `default_max_request_duration` set (its default is 90 seconds): the value too (2026-12-23).
  Held for 11 minutes: the value too (2026-12-27). The client must be as patient: the one in `bao_client.rs` gives up after 300 seconds; `kk` has no limit.
- Hook answers 403 at the `request` stage: the client gets 500 `internal error`, no value. After
  that OpenBao sends the request and response records of that request once more, so decisions
  must be cached by `request.id`.
- OpenBao starts fine while the hook is closed; reads work as soon as the hook is back.

- Paths in the records are normalized already: `a//b`, `a/%62`, `a/../a/b` and a trailing `/` all arrive as `a/b`.
- A request without rights has `error` set in its `request` record too. At start OpenBao sends an `update` of
  `sys/audit/test` without a login. `sys/health` and `sys/seal-status` are not reported.
- Content of a request is hashed, so the hook can not show what a write contains.

## Recovery key and `generate-root`

KeyKnock does not use these any more (see "The phrase, and no owner password" in `architecture.md`).

- `sys/generate-root/*` needs no login, only the recovery key, and answers 405 `unsupported operation` by default:
  the listener option `disable_unauthed_generate_root_endpoints` is `true` since OpenBao 2.5.3 (from the docs of the
  tcp listener; checked: with `false` it works). The reason in the docs: anybody can cancel a running attempt.
- It can be switched on by restarting `bao.exe` with another config. Whether a reload of the config would do was
  not tried (Windows has no SIGHUP). Two restarts with everything between them take about 1.2 s.
- The flow: `PUT attempt` returns `nonce` and `otp` (26 characters); `PUT update {key, nonce}` returns
  `encoded_token`, base64 without padding; XOR with the bytes of `otp` gives the root token. It has no end of life:
  revoke it.
- A wrong key: 400, and the attempt stays open; a second `PUT attempt` is then 400 "already in progress". A restart
  of OpenBao forgets the attempt.
- These requests are in the audit records, without an account, so the hook can refuse them. **The response record of a
  wrong key has no `error`.** The root token has the display name `root`.
- `sys/generate-root-token/*` is the same flow for a login with rights on it; it works with the default config. Not
  used: stores that exist already have no account with that right, except the owner whose password is lost.

## Seal, storage, backup

- `seal "static" { current_key = "env://NAME" current_key_id = ... }` with a 32-byte hex key:
  OpenBao unseals by itself after a restart (about 200 ms). The key must not be in the config file.
- `storage "raft"` on a single node needs `cluster_addr` (KeyKnock uses port + 1).
- Backup: `GET sys/storage/raft/snapshot` (the tray user has this right). A snapshot of a small
  store was 23 KB and contained no plain value.
- Restore: start an **empty** instance with the **same seal key**, then
  `POST sys/storage/raft/snapshot-force` with the snapshot. Checked: the value was readable again.
  So a backup is useless without the seal key: the key has to be kept with the backup, protected
  by something only the owner knows.
- `snapshot-force` needs a token, so the empty instance is initialized first; that init is replaced by the snapshot. The answer comes
  at once, the store changes about 5 seconds later, and `sys/health` may say 200 in between: wait for a login of the backup.
  `sys/init` itself takes about 8 seconds (raft waits).
- **The audit device of the config is part of the store, and OpenBao refuses to change it:** with another `uri` (another hook port) in the
  config a restored store does not start ("modifications to audit devices are not allowed"). So a store keeps its hook port.
- A new kv mount needs a moment before it accepts writes (the test retries).

## Control Groups: do not use

- They exist in OpenBao since 2.7.0 (`control_group` in an ACL policy; the request returns a
  wrapping token, an approver calls `sys/control-group/authorize`, the requester unwraps).
  The flow works in small experiments.
- In the real demo with the tray app, after two questions that nobody answered, **OpenBao froze
  completely**, including `sys/health`, while the hook itself answered in 3 ms. Separate
  experiments with a simple hook did not reproduce it. **The cause was never found.**
- A call to `auth/token/revoke-accessor` for an unanswered request never returned in one test.
- The API cannot list pending requests, and the OpenBao UI has no approval page.
- KeyKnock therefore decides in the audit hook. This is also simpler: one step for the client
  instead of wrap, wait, unwrap.

## kv v2: field names without values

- `GET <mount>/subkeys/<path>` returns the field names of the latest version with `null` values,
  404 when there is no record. A policy needs `read` on `<mount>/subkeys/<path>` for it. The audit
  record has path `<mount>/subkeys/...`; KeyKnock does not show a successful one.

## OpenBao can hang when its database file grows (Windows)

- **What it looks like:** a write never answers, then no login and not even `sys/seal-status`; nothing in the log.
- **Cause** (2026-12-23, OpenBao 2.7.4, stacks taken through `sys/pprof/goroutine` during the hang): the database (bbolt) has to map its file again when
  it outgrows the mapping. For that it waits until no read transaction is open, and everybody else waits for it. A read transaction was still open that no running
  request belonged to, so it waited forever. Which part of OpenBao leaves it open was not found.
- **Why on Windows:** by the comment in OpenBao's code it maps 100 GB at once on 64-bit systems and never has to do it again; here the mapping was seen to start small and
  double (the hang was at 128 KB), so a small store passes such a point often.
- **What KeyKnock does:** it starts OpenBao with `BAO_RAFT_INITIAL_MMAP_SIZE` = 64 MB (`bao_server.rs`). The files take that size on the disk at once.
  The test of the first read hung at the same step 5 times out of 5 without it, and 0 of 3 with it;
  the test of the phrase hung 2 times out of 4 without it, and 0 of 4 with it. A store over 64 MB could hang again.
- Two older hangs may have the same cause, not proven: `DELETE sys/mounts/<name>` of a kv v2 mount that never answered (seen in a loop of create + delete on the 13th
  cycle), and one start right after a restore (264 more starts did not show it again). KeyKnock still deletes no mount.
- The watch in `host.rs` stays: it notices a hang by `sys/seal-status` and starts OpenBao again. In some hangs without the setting `sys/seal-status` still answered, while logins
  that need a read from the database did not. So it also tries a login of an account that does not exist, each time another one (`hang.rs`).

## Other facts

- A mistake that the request made (a wrong password, a policy that can not be read, 400) is no `error` in the audit record: `error` is missing, and the answer has
  `response.data.error`, as a hash. Seen on 2027-01-01 with 2.7.4; before 0.3.18 KeyKnock did not record a wrong password because of this, and called such a change done.
- OpenBao has no events subsystem (`sys/events` does not exist), so audit devices are the only
  hook. (From reading the repository and docs, not from an experiment.)
- The Windows build needs no Docker. Verify a download: GPG signature of `checksums.txt` and the
  SHA-256 of the zip.
- OpenBao's web UI at `http://127.0.0.1:8200/ui` works; the owner logs in with user `owner`.
- A file audit device was used in early experiments; with a refused read the record has
  `error` set and no value.
- After five wrong passwords for an account OpenBao refuses the right one too, with 403, for 15 minutes (`userpass`, on by default; seen in a test with 2.7.4). `user_lockout "userpass"`
  with `disable_lockout = true` in the configuration switches it off.

## What a server of somebody else answers

Sealed, not set up, TLS, few rights, KV 1 and 2: the table in [external.md](external.md). **Trap:** "the login has ended" and "no right for this path" are both 403 and
differ only in the text (`permission denied` alone, or `1 error occurred: * permission denied`).

## Descriptions of records (tried 2026-12-24, 2.7.4)

- `custom_metadata` of a record in KV 2: texts of up to 512 bytes. It belongs to the record, not to a version, so it stays with a new value. The page shows it under
  "Metadata" of the record, not in the list.
- `PATCH secrets/metadata/<record>` (merge patch) changes one key and keeps the others; it needs the right `patch` on `metadata`. `null` removes a key.
- `subkeys` returns it too, so who may look at a record sees its description without a right on `metadata` and without reading a value.
