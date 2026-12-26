# An OpenBao that somebody else runs (issue 37)

**Paused by the owner on 2026-12-26: no more work on this until they ask for it.** What is built stays in the program, frozen:
no new functions, its tests go on running, and a bug that shows or loses a secret is still fixed. Issue 39 may use the door, which is not paused. Why: for one person
it brings no safety over the OpenBao on this computer, and takes some away. Here the audit hook asks also when a program goes straight to OpenBao, and without KeyKnock
nobody gets a value. A server knows nothing of KeyKnock: whoever has a login to it reads there without a question, from any computer that reaches it. What a server is good
for (several people or computers, an administrator who gives and takes rights) the owner does not need now.

Design of 2026-12-24. All steps below are built (`rust/core/src/server.rs`, `servers.rs`, `door.rs`, `rust/tray/src/servers_page.rs`). What it must do: checks E01-E05 in the issue.

## In short

    keyknock.env   JIRA_TOKEN=kk:work@acme/jira#token    or kk:acme/jira#token, when "work" is the place by default
    this computer  "work" is a server: https://bao.example.com, mount "team"
    kk run  ->  door of KeyKnock  ->  who asks? allowed?  ->  GET team/data/acme/jira on that server

- **The place stands before an `@`** (owner, 2026-12-25; before that a server had the name of the company, the first part of a record's name). The owner calls a server as
  they like; `my` is this computer. After the `@` comes the name as it is on the server, below the folder that was given for it.
- **Without a place a name means the place by default** (`Settings::default_place`, `DefaultPlace` in `settings.json`; the list on the page "Servers"): this computer until the
  owner chooses a server. So one person of a team can have `acme/jira` on this computer and another on the server, with the same `keyknock.env`.
- **A record is never taken from another place than the meant one.** When it is missing, `kk run` and `kk vars` say where there is one of the same name (`Host::all_places`), and
  the owner writes that name. For this the lists of names are compared here: a server is not asked for a name that is meant for another place.
- Inside KeyKnock a record on a server is always `work@acme/jira`, in events, permissions and the history, and one on this computer `acme/jira` (`SecretRef::record`).
  The windows say "acme/jira on the server work".
- **The check is the one of the door** (`rust/core/src/door.rs`), which never needed the audit hook. The hook stays the second lock of our own OpenBao and hears
  nothing about a server, so nobody is asked twice.
- The page "Servers" lists this computer first, also when there is no server (owner, 2026-12-25: "none yet" reads as if there were nothing).
- Two names in one project can be the same record (`acme/jira`, `my@acme/jira`). It is asked about once, and the first of their comments without a secret value describes it.
- **KeyKnock only reads from a server.** `kk set`, `import` and `new` always write into our own OpenBao. When a name means a server, also by default, they refuse and say the name
  with `my@`: a record that went here under a short name would not be found by it.

## Where things are kept

| What | Where | Why |
|---|---|---|
| Servers (id, address, CA, mount and folder in it, KV version) and their logins | our own OpenBao, `keyknock/data/servers/<name>` | Encrypted and in the backup. No second place for secrets. `kk` and its accounts have no right there, see below for KeyKnock's own |
| Permissions | where they are now, those for servers in a list of their own (`server_permissions`) with the id of the server | One place to look through and to take back. An older KeyKnock would take one in the same list for a record of the same name here |
| Ask rules | where they are now | They go by the name wherever the record is: `acme/prod-*` holds for `work@acme/prod-db` too, `work@*` is all of a server (`record::has_rule`) |

**The logins need more than a right.** The password of KeyKnock's own account lies in the data folder, and any program of this user can log in with it. So `gate.rs` does
not let a read of `keyknock/data/servers/*` pass as it does for the permissions: it stays `OwnerOnly`, and only a request with the number of this very process and this very
path goes through, as for changes (`Host::mark`). Everything else is refused and leaves a line. A test logs in as that account from outside and must get nothing.

The readable KeePass copy holds only the records, not the servers. Who has only that copy adds the servers again; a login to a server is made new there, not rescued.

So KeyKnock's own store is always there, also for somebody who only wants to use a server. The alternative, a file of its own, would need its own backup and its own way
back after a new Windows; it can come later if people ask for it.

`AccessEvent` and `Permission` get `server` (the id, empty for our own OpenBao), and a permission covers only its own server and account. The
account is in `who`, as today: the user on that server, or the display name of the token (E05). An ask rule needs no id: it goes by the
name wherever the record is, which can only make KeyKnock ask more. The id is random and never used
again. Removing a server takes back its permissions. Another address, mount, folder or account gives the server a new id and takes back the permissions of the old one,
because behind the same name there are other secrets then; an answer to a question that was still open holds for nothing. A server that is damaged, or deleted on the
OpenBao page, keeps its permissions until it is removed in KeyKnock: the owner can still repair it. What the owner edits by hand on the OpenBao page
keeps the id. So does a new token in place of an old one: mostly it is the old one renewed, the same records are behind it, and its display name in `who` still has to be the same.

The path has the name and not the id, so there are never two servers of one name. A name can not be changed: it is in the `keyknock.env` of projects. When the server that is the
place by default is removed, this computer is it again. Two names
that differ only in capital letters are refused.

"`acme/*` for 1 hour" would be the whole server: this button is not shown for its records. For records that are here it stays and covers only those.

Only the usual account of KeyKnock (`default`) reads from servers: what a restricted account may read is written in the policies of our own OpenBao, which a server does
not know.

## The login

A token, or a user and a password (userpass; a login for every order, ended after it). The owner types it into a window of KeyKnock, never into `kk` or a chat.

- **One refused login is the last one.** Five wrong passwords lock the account on the server for 15 minutes, for everybody who uses it. After the first refusal KeyKnock
  keeps "the login was refused" with the server, also over a restart, and sends no login until the owner has changed it or pressed "Try again", which is a line in the history. Logins with a
  password go to a server one after another, so that several programs at once are one try too. A token locks nothing and is tried every time. A refusal that can not be
  saved is kept in memory, so it holds until KeyKnock is closed.
- **Another address needs the login once more**: a login must not get to a server it was not made for.
- https only, except for `127.0.0.1` (a server in Docker on this computer). While such a server is stopped, another user of this computer could take its port and get the
  login; the window says so when such an address is added. An own CA can be given as a file, and then only that one is trusted, not those of the system; the form shows its name, its last day and its fingerprint, because "your CA file" did not tell the owner which one was chosen (2026-12-26); "do not check the certificate" does not exist.
- No redirects: a header with the token would go along to another address. The answer names the address, and the owner decides.
- `why`, program and folder stay here: they tell the owner of the server things about this computer.
- The client for servers is a type of its own that can only ask for the state, log in and out, look and read. What it can not do (init, unseal, write) nobody can call by mistake.

## A read

1. All names are sorted by server. What can not be read is said before anybody is asked, as far as the server tells (below).
2. One question for all records, whether they are here or on a server.
3. After the answer: read, **write the line into the history, then give the value**. For our own OpenBao the hook writes that line; here nobody else does. When the line can not be
   written, the value is thrown away and the program gets an error. The corner window comes with the line, as for
   every read. The owner's click is in the history from before the read; a read by an "always" has only the line after it.
4. All values or none, and never from another server than the named one.

`Read` of a server is only what went through KeyKnock on this computer, and the history says so.

## What a server answers

Tried on 2026-12-24 with throwaway servers, OpenBao 2.7.4:

| Case | Answer | Shown as |
|---|---|---|
| Not set up | `sys/health` 501; a read 503 "Vault is sealed" | the server is not set up |
| Sealed | `sys/health` 503 with `sealed: true`; a read 503 | the server is sealed, its owner has to open it |
| Nobody there, wrong name | no connection | not reachable |
| Unknown CA | the TLS handshake fails | the certificate is not trusted |
| http to an https port | 400, plain text, not JSON | not an OpenBao address, try https |
| Wrong user or password | 400, the same for both | the login was refused |
| Account locked after wrong passwords, or no userpass on the server | 403 with exactly `permission denied` for the login, the same for both; when locked also with the right password | the account is locked, wait 15 minutes, or there is no such way to log in |
| The server wants a second factor (TOTP, Duo, Okta, PingID) | 200 with an empty `client_token` and `mfa_requirement` | the server wants a second factor; use a token |
| Token ended or made up | 403 with exactly `permission denied`, also for `auth/token/lookup-self` | the login has ended |
| No right for this path | 403 with `1 error occurred: * permission denied` | the server does not allow it |
| Namespace that does not exist | 404 `namespace not found` | (namespaces come later) |
| Record not there, or deleted | 404 | no such record |

- The two 403 differ only in their text, which can change. So a 403 of a read is followed by `lookup-self`, and when that is not clear either, KeyKnock says both.
- **KV version:** `sys/internal/ui/mounts/<mount>/<record>` tells it to every login that may read there, also without the default policy. KeyKnock asks
  for it after every login (`Session::find_version`), so the `kv` that is kept with the server counts only when the server does not tell.
- **May it be read?** `sys/capabilities-self` answers with the default policy, without reading anything. Without that policy it is 403: then it is known only by reading.
- **Does it exist, which fields?** `subkeys` needs a right of its own, which many logins will not have, and KV version 1 has no `subkeys`. Then "missing" is known only
  after the owner's answer, `kk vars` says "not known before it is read", and a name can be typed although it is not in any list.

In the history: `Refused` stays KeyKnock's own no, `RefusedByServer` is the server's, `Failed` is no answer or an ended login (B09 wants that line too).

## Steps, a pull request each

1. **Done:** the client for servers, with the table above as tests against a second real OpenBao (`rust/core/tests/server.rs`).
2. **Done:** servers in our own store (`servers.rs`), their names, `server` in events and permissions, the one try of a refused password.
3. **Done:** the door reads from both (`Host::read_with`), one question for both, "acme/jira on the server work" in the question and the history.
   When the server gives nothing: `ReadOutcome::ServerFailed`, exit code 5 when it said no, 4 when the record or field is not there (without the advice to `kk set` it here), otherwise 3.
4. **Done:** the page "Servers" in the settings: add, check, change, remove. "Save and check" saves first and then logs in, so a server that is down can be added too. It asks no server before the owner presses something.
5. **Done:** `kk vars` says what the server tells before a read (there, missing, not allowed, not known, or why the server does not answer), and `kk list` shows the names on
   each server (`Session::list`: at most 1000 names, 10 seconds). Neither reads a value or asks the owner; both log in there, and a refused password is not sent again. What is missing
   there gives exit code 4 without the advice to `kk set` it here.
6. **Done** (2026-12-25): the place before an `@` and the place by default, see above. Nobody had a server yet, so nothing was moved over: a permission or a history line for a
   server from before would not fit any more.

Later: a second factor at the login, several accounts for one server, namespaces, renewing a token, proxies, http in the own network, writing.
