using System.Text;
using System.Text.Json;

namespace KeyKnock;

/// <summary>What a backup holds. All of it is encrypted in the file.</summary>
/// <param name="Snapshot">OpenBao's own snapshot, encrypted by OpenBao with the seal key.</param>
/// <param name="Keys">The seal key and the passwords of KeyKnock's accounts.</param>
public sealed record BackupContent(DateTimeOffset Time, byte[] Snapshot, Dictionary<string, string> Keys, Settings Settings, string Clients);

/// <summary>
/// A backup file: a mark, the <see cref="KeyLock"/> of the recovery phrase as one line of JSON, the content encrypted
/// with the store key. So the nightly backup needs no phrase. The lock of the owner password is not in it.
/// </summary>
public static class BackupFile
{
    const string Mark = "KEYKNOCK-BACKUP-1\n";

    public static byte[] Write(KeyLock phrase, byte[] key, BackupContent content)
    {
        var head = Encoding.UTF8.GetBytes(Mark + JsonSerializer.Serialize(phrase) + "\n");
        return [.. head, .. Aes.Encrypt(key, JsonSerializer.SerializeToUtf8Bytes(content), head)];
    }

    public static KeyLock ReadLock(byte[] file) => Head(file).Lock;

    /// <exception cref="InvalidDataException">The file is damaged, or it belongs to another key.</exception>
    public static BackupContent Read(byte[] file, byte[] key)
    {
        var (_, length) = Head(file);
        var plain = Aes.Decrypt(key, file.AsSpan(length), file.AsSpan(0, length)) ?? throw new InvalidDataException("The backup file is damaged.");
        return JsonSerializer.Deserialize<BackupContent>(plain) ?? throw new InvalidDataException("The backup file is empty.");
    }

    static (KeyLock Lock, int Length) Head(byte[] file)
    {
        var mark = Encoding.UTF8.GetBytes(Mark);
        if (!file.AsSpan().StartsWith(mark)) throw new InvalidDataException("This is not a KeyKnock backup.");
        var end = Array.IndexOf(file, (byte)'\n', mark.Length);
        try
        {
            if (end > 0 && JsonSerializer.Deserialize<KeyLock>(file.AsSpan(mark.Length, end - mark.Length)) is { Salt: not null, Key: not null } l) return (l, end + 1);
        }
        catch (JsonException) { }
        throw new InvalidDataException("The backup file is damaged.");
    }
}
