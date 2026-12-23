using System.Text.RegularExpressions;

namespace KeyKnock;

public enum Verdict
{
    /// <summary>Nothing to decide.</summary>
    Pass,
    /// <summary>A read of secret values: passes when the owner allowed it to this program and no ask rule matches the record.</summary>
    Read,
    /// <summary>Everything else: only the owner, or KeyKnock itself carrying out a change the owner allowed.</summary>
    OwnerOnly,
    /// <summary>By a root token: only during the first setup and a restore.</summary>
    Root,
}

/// <summary>
/// What a request to OpenBao needs before it may run. It is a list of what is allowed: a path KeyKnock does
/// not know is for the owner only. OpenBao checks the rights of the account as well, before this.
/// </summary>
public static partial class Gate
{
    /// <param name="account">OpenBao's display name of the login, such as "userpass-default"; empty without a login.</param>
    public static Verdict Judge(string account, string operation, string path)
    {
        if (account == "root") return Verdict.Root;
        if (account == "userpass-" + Setup.OwnerUser) return Verdict.Pass; // the owner typed the owner password
        if (account.Length == 0 && path == "sys/audit/test") return Verdict.Pass; // OpenBao tries the audit device at start
        if (operation == "read" && SecretData().IsMatch(path)) return Verdict.Read;
        if (operation is "read" or "list" && Look().IsMatch(path)) return Verdict.Pass;
        if (operation == "update" && Login().IsMatch(path)) return Verdict.Pass;
        if (account == "userpass-" + AccessEvent.TrayUser && operation == "read" && path is "sys/storage/raft/snapshot" or Setup.PermissionsPath) return Verdict.Pass;
        return Verdict.OwnerOnly;
    }

    [GeneratedRegex(@"^secrets/data/.")] private static partial Regex SecretData();
    // Names of records and fields, the ask rules, a policy: no secret values. The rest is what the OpenBao page asks before a login.
    [GeneratedRegex(@"^(secrets/(metadata|subkeys)/.*|keyknock/data/ask|sys/policies/acl/client-[^/]+|sys/internal/ui/.+|auth/token/lookup-self)\z")] private static partial Regex Look();
    [GeneratedRegex(@"^(auth/userpass/login/[^/]+|auth/token/(lookup|renew|revoke)-self|sys/capabilities-self|sys/wrapping/(lookup|unwrap))\z")] private static partial Regex Login();
}
