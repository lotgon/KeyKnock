using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace KeyKnock;

/// <summary>The backup phrase: random words, so that it can be written down and typed without mistakes.</summary>
public static class BackupPhrase
{
    public const int Length = 5;

    static readonly Lazy<string[]> List = new(() =>
    {
        using var reader = new StreamReader(typeof(BackupPhrase).Assembly.GetManifestResourceStream("words.txt")!);
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    });

    public static IReadOnlyList<string> Words => List.Value;

    public static string New() => string.Join(' ', Enumerable.Range(0, Length).Select(_ => Words[RandomNumberGenerator.GetInt32(Words.Count)]));

    /// <summary>Capital letters, line ends, commas and more than one space do not matter.</summary>
    public static string Normalize(string typed) =>
        string.Join(' ', typed.ToLowerInvariant().Split([' ', '\t', '\r', '\n', ',', '-', '.'], StringSplitOptions.RemoveEmptyEntries));
}

/// <summary>What a backup holds. All of it is encrypted in the file.</summary>
/// <param name="Snapshot">OpenBao's own snapshot, encrypted by OpenBao with the seal key.</param>
/// <param name="Keys">The seal key and the passwords of KeyKnock's accounts.</param>
public sealed record BackupContent(DateTimeOffset Time, byte[] Snapshot, Dictionary<string, string> Keys, Settings Settings, string Clients);

/// <summary>The readable start of a backup file: how the phrase opens the backup key.</summary>
/// <param name="Key">The backup key, encrypted with a key that Argon2id makes from the phrase.</param>
public sealed record BackupLock(string Id, int MemoryKb, int Iterations, int Lanes, byte[] Salt, byte[] Key);

public sealed class WrongPhraseException() : Exception("The phrase does not open this backup.");

/// <summary>
/// A backup file: a mark, the <see cref="BackupLock"/> as one line of JSON, the encrypted content.
/// The content is encrypted with a random backup key, and only that key with the phrase. So the nightly
/// backup needs no phrase, and the slow Argon2id runs only when the phrase is made or a backup is restored.
/// </summary>
public static class BackupFile
{
    const string Mark = "KEYKNOCK-BACKUP-1\n";
    const int NonceSize = 12, TagSize = 16;
    public const int MemoryKb = 1024 * 1024, Iterations = 3, Lanes = 4;

    /// <summary>A new backup key, locked with the phrase.</summary>
    public static (BackupLock Lock, byte[] Key) NewLock(string phrase, int memoryKb = MemoryKb)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var salt = RandomNumberGenerator.GetBytes(16);
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant();
        return (new(id, memoryKb, Iterations, Lanes, salt, Encrypt(Stretch(phrase, salt, memoryKb, Iterations, Lanes), key, Encoding.UTF8.GetBytes(Mark))), key);
    }

    /// <summary>The backup key. Takes seconds and a lot of memory, on purpose: so does every guess of a thief.</summary>
    public static byte[] Unlock(BackupLock l, string phrase)
    {
        // the numbers come from a file: do not let a damaged one take all memory
        if (l.MemoryKb is < 8 or > 4 * MemoryKb || l.Iterations is < 1 or > 20 || l.Lanes is < 1 or > 16) throw new InvalidDataException("The backup file is damaged.");
        return Decrypt(Stretch(phrase, l.Salt, l.MemoryKb, l.Iterations, l.Lanes), l.Key, Encoding.UTF8.GetBytes(Mark)) ?? throw new WrongPhraseException();
    }

    static byte[] Stretch(string phrase, byte[] salt, int memoryKb, int iterations, int lanes)
    {
        var argon = new Argon2BytesGenerator();
        argon.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id).WithVersion(Argon2Parameters.Version13)
            .WithSalt(salt).WithMemoryAsKB(memoryKb).WithIterations(iterations).WithParallelism(lanes).Build());
        var result = new byte[32];
        argon.GenerateBytes(Encoding.UTF8.GetBytes(BackupPhrase.Normalize(phrase)), result);
        return result;
    }

    public static byte[] Write(BackupLock l, byte[] key, BackupContent content)
    {
        var head = Encoding.UTF8.GetBytes(Mark + JsonSerializer.Serialize(l) + "\n");
        return [.. head, .. Encrypt(key, JsonSerializer.SerializeToUtf8Bytes(content), head)];
    }

    public static BackupLock ReadLock(byte[] file) => Head(file).Lock;

    /// <exception cref="InvalidDataException">The file is damaged, or it belongs to another key.</exception>
    public static BackupContent Read(byte[] file, byte[] key)
    {
        var (_, length) = Head(file);
        var plain = Decrypt(key, file.AsSpan(length), file.AsSpan(0, length)) ?? throw new InvalidDataException("The backup file is damaged.");
        return JsonSerializer.Deserialize<BackupContent>(plain) ?? throw new InvalidDataException("The backup file is empty.");
    }

    static (BackupLock Lock, int Length) Head(byte[] file)
    {
        var mark = Encoding.UTF8.GetBytes(Mark);
        if (!file.AsSpan().StartsWith(mark)) throw new InvalidDataException("This is not a KeyKnock backup.");
        var end = Array.IndexOf(file, (byte)'\n', mark.Length);
        try
        {
            if (end > 0 && JsonSerializer.Deserialize<BackupLock>(file.AsSpan(mark.Length, end - mark.Length)) is { Salt: not null, Key: not null } l) return (l, end + 1);
        }
        catch (JsonException) { }
        throw new InvalidDataException("The backup file is damaged.");
    }

    // AES-256-GCM: nonce, tag, encrypted bytes
    static byte[] Encrypt(byte[] key, byte[] plain, byte[] bound)
    {
        var result = new byte[NonceSize + TagSize + plain.Length];
        RandomNumberGenerator.Fill(result.AsSpan(0, NonceSize));
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(result.AsSpan(0, NonceSize), plain, result.AsSpan(NonceSize + TagSize), result.AsSpan(NonceSize, TagSize), bound);
        return result;
    }

    static byte[]? Decrypt(byte[] key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> bound)
    {
        if (data.Length < NonceSize + TagSize) return null;
        var plain = new byte[data.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        try { aes.Decrypt(data[..NonceSize], data[(NonceSize + TagSize)..], data.Slice(NonceSize, TagSize), plain, bound); }
        catch (AuthenticationTagMismatchException) { return null; }
        return plain;
    }
}
