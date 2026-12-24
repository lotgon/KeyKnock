//! What a request to OpenBao needs before it may run. It is a list of what is allowed: a path KeyKnock does not know is
//! for the owner only. OpenBao checks the rights of the account as well, before this.

use regex::Regex;
use std::sync::LazyLock;

pub const OWNER_USER: &str = "owner";
/// KeyKnock's own account.
pub const TRAY_USER: &str = "keyknock";
/// The kv mount of KeyKnock's own records.
pub const RULES_MOUNT: &str = "keyknock";
pub const RULES_PATH: &str = "keyknock/data/ask";
pub const PERMISSIONS_PATH: &str = "keyknock/data/permissions";
/// The servers with their logins, one record each. Nobody but the owner and this process gets them, so [`judge`] does not know them.
pub const SERVERS_DATA: &str = "keyknock/data/servers/";
pub const SERVERS_META: &str = "keyknock/metadata/servers/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing to decide.
    Pass,
    /// A read of secret values: passes when the owner allowed it to this program and no ask rule matches the record.
    Read,
    /// Everything else: only the owner, or KeyKnock itself carrying out a change the owner allowed.
    OwnerOnly,
    /// By a root token: only during the first setup and a restore.
    Root,
}

// Names of records and fields, the ask rules, a policy: no secret values. The rest is what the OpenBao page asks before a login.
static LOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(secrets/(metadata|subkeys)/.*|keyknock/data/ask|sys/policies/acl/client-[^/]+|sys/internal/ui/.+|auth/token/lookup-self)$").unwrap()
});
static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(auth/userpass/login/[^/]+|auth/token/(lookup|renew|revoke)-self|sys/capabilities-self|sys/wrapping/(lookup|unwrap))$").unwrap()
});

/// `account`: OpenBao's display name of the login, such as "userpass-default"; empty without a login.
pub fn judge(account: &str, operation: &str, path: &str) -> Verdict {
    let user = account.strip_prefix("userpass-");
    match operation {
        _ if account == "root" => Verdict::Root,
        _ if user == Some(OWNER_USER) => Verdict::Pass,
        _ if account.is_empty() && path == "sys/audit/test" => Verdict::Pass, // OpenBao tries the audit device at start
        "read" if path.strip_prefix("secrets/data/").is_some_and(|record| !record.is_empty()) => Verdict::Read,
        "read" | "list" if LOOK.is_match(path) => Verdict::Pass,
        "update" if LOGIN.is_match(path) => Verdict::Pass,
        "read" if user == Some(TRAY_USER) && ["sys/storage/raft/snapshot", PERMISSIONS_PATH].contains(&path) => Verdict::Pass,
        _ => Verdict::OwnerOnly,
    }
}
