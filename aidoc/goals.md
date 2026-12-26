# Goals: what the owner wants

The acceptance criteria (B01-B12, from the owner on 2026-12-23) and how far the product is: [review-2026-12-23.md](review-2026-12-23.md).
The first read by a program asks, the answer can be kept, and every permission can be seen and taken back (done 2026-12-23).

## Concept 2.0 (owner, 2026-12-23)

"The user sees every access to a secret, even when it is allowed already. From the notification they can open the history, see which rule
applied, and take the permission back." KeyKnock becomes the control of access in front of **any** OpenBao:

- **On this computer (Managed):** what exists today; KeyKnock runs OpenBao, its backups and its recovery.
- **On a server of the user, or an OpenBao that exists already (External; paused by the owner on 2026-12-26):** KeyKnock connects with the rights it was given, changes nothing on the server, and moves
  no secrets. The owner of the server answers for unsealing and backups. No local copy of values.
  KeyKnock's own small store is there in this case too: it keeps the logins and the permissions ([external.md](external.md)). Issue [37](https://github.com/lotgon/KeyKnock/issues/37).
- **Command line and MCP** go through one check ([39](https://github.com/lotgon/KeyKnock/issues/39)); the corner window gets "open the history" and "take back" ([38](https://github.com/lotgon/KeyKnock/issues/38)).
- Later stages: several profiles at once, a Docker Compose template, company logins, central audit and policies.
- Two answers are separate: a permission in KeyKnock never widens the rights on the server, and the server's rights never skip KeyKnock's question.

New checks: E01-E05 (external), N01-N03 (notifications); how far they are: end of [review-2026-12-23.md](review-2026-12-23.md).

The owner is a developer with dozens of projects on one Windows PC. Each project has its own
`.env` file with connection passwords and tokens, and AI coding agents work in those projects.
The owner's statements below are translated from Russian.

## The goals, in the owner's order

1. **Know who reads what.** "I want to be sure where you [the AI agent] get access and where I
   do, that nothing extra is read and the data goes nowhere." For every access the owner sees
   which project or service, which secret, which program, when.
2. **A popup for every access is the main thing.** "Still, the main thing I need is a popup
   saying that this or that was accessed", "like a chat message arriving". A small window in the corner
   of the screen, like a chat message, for each read. It must not steal the keyboard focus.
3. **Nothing extra is read.** Each project may read only its own list of secrets (least rights).
4. **A history**: which service read what and when. No values in it.
5. **Confirmation for important secrets, as a popup window, not an admin page.** "I don't need
   it in an admin page, I need a popup!" Buttons the owner asked for by name:
   - deny, allow once;
   - "allow reading this password again for an hour";
   - "allow reading the whole repository for an hour" (implemented as: every record of the same
     company, `acme/*`, for this account).
6. **One central store** instead of many `.env` files. The owner's remark about the files: a scope
   per project is good, "but the scopes often overlap": the same password sits in several files.
   So: a value is stored once, several projects point to it, each with its own list.
   Clarified later by the owner: **a secret belongs to a service of a company, not to a project.**
   "I simply have a Jira that I work with; fifteen projects use it, and I want it to be global."
   The owner expects to store it as company / service, with several accounts of one service
   where needed (a read-only viewer and an admin).
7. **Backups are made regularly and by themselves.** "So that I do not have to think whether
   backups are made." Includes a check that a backup can really be restored.
8. **A convenient way to look at what is there**: the structure of the secrets (not the values),
   when each was accessed, the history. A GUI, opened from the tray.
9. **A trace that an intruder cannot erase.** "A hacker gets a password, but he cannot delete the
   notification that he accessed it", for example because a copy was already sent to an outside
   place (a monitoring server, a Telegram chat).

10. **One committed file per project that lists every variable the project may use**, the same
    for everybody on the team. No values in it. Each person's own KeyKnock resolves the names to
    that person's own credentials. Plain `.env` files with values are not used any more.
    This file is the **single place** where a project's variables are listed: documentation and
    AI skills of the project use the variable names and point to this file, instead of each
    skill describing its own variables ("otherwise it is blurred across the skills").

## Limits set by the owner

- **Open source only.** No paid or closed products, also not for parts of the feature set.
- **No server is required.** The store on the owner's own computer stays the simplest way, without Docker. Since concept 2.0 a server is possible, by choice.
- **Protection from a hacker is secondary.** The owner is an administrator of the PC and knows
  that an administrator can get around anything. The aim is order and visibility, not a fortress.
  Do not over-engineer against a local attacker and do not lecture about it.
- **The project is public and generic.** It is a product for anybody, not a script for one setup.
- **The owner wants the project to be found** by people who search for such a tool.

## How the owner uses it (expected daily flow)

- KeyKnock starts with Windows and sits near the clock.
- Projects and AI agents run their programs through `kk run -- <program>`.
- A read of an ordinary secret: the corner window flashes, nothing to do.
- A read of a production secret: a question window appears; the owner clicks one of four buttons.
- Sometimes the owner opens the history or the list of secrets from the tray menu.
- Backups run at night without any action.

## What "done" means for the first real use

The owner moves real passwords only after seeing, on made-up data: the corner window, the question
window with working buttons, the history, a backup **and a restore from it**.
