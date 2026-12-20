# KeyKnock

**See who reads your passwords, and say yes or no.**

KeyKnock is a small Windows tray app on top of [OpenBao](https://openbao.org), the open source secret store.
OpenBao keeps the secrets and checks the access. KeyKnock makes every access visible:

- a small window in the corner of the screen for every read: who, which secret, when;
- an Allow / Deny window for the secrets you mark as important;
- a history of all requests, without the values;
- automatic backups, checked by restoring them.

OpenBao reports every request to KeyKnock through its HTTP audit device. When KeyKnock is not running,
OpenBao cannot write its audit record, so it gives out no secrets at all.

KeyKnock is not a protection from somebody who already has administrator rights on your computer.

> **Status: in development, there is no release yet.** Do not keep real passwords in it.

## License

[MIT](LICENSE). OpenBao is a separate project with its own license (MPL-2.0). KeyKnock is not affiliated with it.
