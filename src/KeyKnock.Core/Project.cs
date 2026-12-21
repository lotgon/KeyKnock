namespace KeyKnock;

/// <summary>What a variable of keyknock.env points to on this computer.</summary>
public enum VarState { Plain, Present, MissingRecord, MissingField, NotAllowed }

public sealed record VarCheck(EnvLine Line, VarState State, bool Asks);

/// <summary>The variables of a project and the records they point to.</summary>
public static class Project
{
    /// <summary>
    /// Checks every variable without reading a value: OpenBao gives the field names of a record without
    /// their values (subkeys), so nothing is shown to the owner and nothing is asked.
    /// </summary>
    public static async Task<List<VarCheck>> Check(BaoClient client, IEnumerable<string> ask, IEnumerable<EnvLine> lines)
    {
        var known = new Dictionary<string, (int Status, List<string>? Fields)>();
        var result = new List<VarCheck>();
        foreach (var line in lines)
        {
            if (line.Secret is not { } secret) { result.Add(new(line, VarState.Plain, false)); continue; }
            if (!known.TryGetValue(secret.Name, out var record)) known[secret.Name] = record = await Setup.Fields(client, secret.Name);
            var state = record.Status switch
            {
                403 => VarState.NotAllowed,
                404 => VarState.MissingRecord,
                _ => record.Fields!.Contains(secret.Field) ? VarState.Present : VarState.MissingField,
            };
            result.Add(new(line, state, ask.Any(p => Settings.Matches(p, secret.Name))));
        }
        return result;
    }

    /// <summary>The command that adds what is missing, for the message to the user.</summary>
    public static string SetCommand(SecretRef secret) => "kk set " + secret.ToString()[SecretRef.Scheme.Length..];
}
