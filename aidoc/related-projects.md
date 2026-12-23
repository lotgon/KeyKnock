# Related projects and how to be found

Result of a search in December 2026 (GitHub, documentation, articles). The details below come
from that search and were not checked by running the tools.

## Is there already such a tool for OpenBao or Vault?

No. Nothing was found that shows a desktop notification per read, a desktop approval window, or
a light viewer of the audit log for OpenBao or Vault.

- **VaultAIDE** (`DigitalOnUs/VaultAIDE`, MIT): a Slack bot that reads Vault's socket audit device
  and posts events to Slack. Needs Docker, Nginx and Slack; last real work in 2020. It shows that
  reading the audit stream is a sound approach.
- Approval bots for Control Groups (Slack, Telegram): only tutorials, no tools.
- General admin UIs for OpenBao exist (`hasdfa/openbao-ui`, `boharasirshak/openbao-ui`); no
  notifications or approvals were seen in them.

## Closest: local secret brokers for AI agents

They keep their own encrypted vault; none uses OpenBao; none has backups with a restore check.

| Project | Has | Lacks |
|---|---|---|
| **kv** (`DFanso/key-vault-for-llm`, MIT/Apache-2.0, Windows/macOS/Linux) | tray icon, approval window (Deny / Allow once / Allow for the session), searchable audit tab, `exec` with output scrubbing including base64, hex, URL-encoded and JSON forms, MCP server | "for an hour", backups; a few months old |
| **QBit Vault** (`qbitdevz/qbit-vault`, MIT, Go) | native approval dialog (Once / Always in this project / Session), tamper-evident audit log, `exec` with `[REDACTED:NAME]`, encrypted export | history only in the terminal; a toast per read is not mentioned |
| **skm** (`Zazel-pixel/skm`, MIT, Linux only) | passphrase per use, time window (`--ttl 1h`), output scrubbing; a good "what it does not protect" section | GUI, Windows |
| **Infisical Agent Vault** (`Infisical/agent-vault`) | HTTP credential proxy for agents | desktop approvals and notifications |

## Worth borrowing

- Masking of **encoded forms** of a secret in program output (base64, hex, URL-encoded, JSON
  escaped), and of a value split across two reads of the output.
- Refusing **dangerous variables** in `kk run` (`LD_PRELOAD` and its relatives), so a
  `keyknock.env` cannot be used to inject code.
- A **tamper-evident history** (each line carries a hash of the previous one).
- An honest **"what it does not protect"** section (the README has a first version).
- An **MCP server** as another way for agents to ask (a goal since concept 2.0, issue 39).

## What makes KeyKnock different (use these words in the README and posts)

- It sits on OpenBao: storage, encryption and rights are done by a mature project.
- The check is in the store's audit path, so it holds for every client, not only for a wrapper.
- A corner window for **every** read, not only for approvals.
- Sharing of one secret between many projects, with a list per project; migration from `.env`.

## How to be found

The search that produced this page used queries like "openbao tray", "vault desktop
notification", "secrets approval AI agents", and looked at awesome lists, Reddit and Hacker News.

1. Code on GitHub, not only a README.
2. Repository topics: `openbao`, `vault`, `secrets-management`, `audit-log`,
   `desktop-notifications`, `tray-app`, `windows`, `human-in-the-loop`, `ai-agents`,
   `claude-code`, `dotenv`.
3. The words people type, in the first lines of the README: "desktop notification for every
   secret read", "approval popup", "for AI coding agents (Claude Code, Cursor)", "replacement
   for .env files".
4. A screenshot or GIF of the corner window and the question window at the top of the README.
5. A release with a ready zip.
6. After the release: a post in OpenBao's GitHub Discussions (Show and tell), a request to the
   awesome lists for Vault/OpenBao, r/selfhosted, Show HN. The assistant drafts the texts, the
   owner publishes them.
