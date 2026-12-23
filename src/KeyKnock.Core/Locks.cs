using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace KeyKnock;

public sealed class WrongPhraseException() : Exception("These are not the words of the recovery phrase.");
public sealed class WrongPasswordException() : Exception("Wrong owner password.");

/// <summary>A key locked with a text a person knows: Argon2id makes the key of the lock from the text.</summary>
/// <param name="Id">Tells the locks apart, for file names.</param>
/// <param name="Key">The locked key.</param>
public sealed record KeyLock(string Id, int MemoryKb, int Iterations, int Lanes, byte[] Salt, byte[] Key)
{
    const int UsualMemoryKb = 256 * 1024;
    static readonly byte[] Bound = "KEYKNOCK-LOCK-1"u8.ToArray();

    /// <returns>The lock, and what Argon2id made from the text.</returns>
    public static (KeyLock Lock, byte[] Stretched) New(string text, byte[] key)
    {
        var l = Fresh() with { Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(3)).ToLowerInvariant() };
        var stretched = l.Stretch(text);
        return (l with { Key = Aes.Encrypt(stretched, key, Bound) }, stretched);
    }

    /// <summary>The usual numbers and a new salt, no key yet.</summary>
    public static KeyLock Fresh() => new("", UsualMemoryKb, 3, 4, RandomNumberGenerator.GetBytes(16), []);

    /// <summary>Takes most of a second and 256 MB, on purpose: so does every guess of a thief.</summary>
    public byte[] Stretch(string text) => Stretch(Encoding.UTF8.GetBytes(text));

    public byte[] Stretch(byte[] text)
    {
        // the numbers come from a file: do not let a damaged one take all memory
        if (MemoryKb is < 8 or > 4 * UsualMemoryKb || Iterations is < 1 or > 20 || Lanes is < 1 or > 16) throw new InvalidDataException("The file is damaged.");
        var argon = new Argon2BytesGenerator();
        argon.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id).WithVersion(Argon2Parameters.Version13)
            .WithSalt(Salt).WithMemoryAsKB(MemoryKb).WithIterations(Iterations).WithParallelism(Lanes).Build());
        var result = new byte[32];
        argon.GenerateBytes(text, result);
        return result;
    }

    /// <summary>The key, or null when the text was another one.</summary>
    public byte[]? Open(byte[] stretched) => Aes.Decrypt(stretched, Key, Bound);
}

/// <summary>The recovery phrase: random words, so that it can be written down and typed without mistakes.</summary>
public static class Phrase
{
    public const int Length = 5;

    static readonly Lazy<string[]> List = new(() =>
    {
        using var reader = new StreamReader(typeof(Phrase).Assembly.GetManifestResourceStream("words.txt")!);
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    });

    public static IReadOnlyList<string> Words => List.Value;

    public static string New() => string.Join(' ', Enumerable.Range(0, Length).Select(_ => Words[RandomNumberGenerator.GetInt32(Words.Count)]));

    /// <summary>Capital letters, line ends, commas and more than one space do not matter.</summary>
    public static string Normalize(string typed) =>
        string.Join(' ', typed.ToLowerInvariant().Split([' ', '\t', '\r', '\n', ',', '-', '.'], StringSplitOptions.RemoveEmptyEntries));

    /// <returns>The lock, and the password of OpenBao's account <see cref="Setup.PhraseUser"/>.</returns>
    public static (KeyLock Lock, string Account) Lock(string phrase, byte[] key)
    {
        var (l, stretched) = KeyLock.New(Normalize(phrase), key);
        return (l, AccountPassword(stretched));
    }

    /// <exception cref="WrongPhraseException"/>
    public static (byte[] Key, string Account) Open(KeyLock l, string phrase)
    {
        var stretched = l.Stretch(Normalize(phrase));
        return (l.Open(stretched) ?? throw new WrongPhraseException(), AccountPassword(stretched));
    }

    // From the phrase and not from the store key: a running KeyKnock holds the store key, but can not set a new owner password with it.
    static string AccountPassword(byte[] stretched) => Convert.ToHexString(HMACSHA256.HashData(stretched, "keyknock account of the phrase"u8));
}

/// <summary>What an opened store needs, in memory only.</summary>
/// <param name="Key">The store key, which also encrypts the backups. null: a store made before there was a phrase.</param>
/// <param name="Seal">OpenBao's seal key.</param>
public sealed record StoreKey(byte[]? Key, string Seal)
{
    /// <summary>Not the values: a record would print them.</summary>
    public override string ToString() => "StoreKey";
}

/// <summary>
/// The locks of the store, one encrypted file in the data folder. A random store key opens the seal key, and both the
/// recovery phrase and the owner password open the store key. One file, so that a change happens completely or not at all.
/// </summary>
/// <param name="Seal">The seal key, encrypted with the store key.</param>
public sealed record StoreLocks(KeyLock Phrase, KeyLock Password, byte[] Seal)
{
    const string Name = "lock", Saved = "open";
    static readonly byte[] Bound = "KEYKNOCK-SEAL-1"u8.ToArray();

    public static bool Exist(DataFolder data) => data.HasSecret(Name);

    public static StoreLocks Load(DataFolder data) => !Exist(data) ? throw new InvalidOperationException("This store has no recovery phrase yet.")
        : JsonSerializer.Deserialize<StoreLocks>(data.LoadSecret(Name)) ?? throw new InvalidDataException("The locks of the store are damaged.");

    public void Save(DataFolder data) => data.SaveSecret(Name, JsonSerializer.Serialize(this));

    /// <summary>Locks for a store key that the phrase opens already.</summary>
    public static StoreLocks New(KeyLock phrase, string password, byte[] key, string seal) =>
        new(phrase, KeyLock.New(password, key).Lock, Aes.Encrypt(key, Encoding.UTF8.GetBytes(seal), Bound));

    /// <exception cref="WrongPasswordException"/>
    public StoreKey OpenWithPassword(string password) => With(Password.Open(Password.Stretch(password)) ?? throw new WrongPasswordException());

    /// <exception cref="WrongPhraseException"/>
    public StoreKey OpenWithPhrase(string phrase) => With(KeyKnock.Phrase.Open(Phrase, phrase).Key);

    /// <summary>
    /// The store works without an owner password: the store key lies in the data folder, under DPAPI, together with the random
    /// password KeyKnock made for the owner's account in OpenBao. Copied files are then as safe as the Windows password.
    /// </summary>
    public static bool OpensByItself(DataFolder data) => data.HasSecret(Saved);

    /// <param name="ownerPassword">null: the owner knows it, only the start does not ask (a setting of one day in December 2026).</param>
    internal static void OpenByItself(DataFolder data, byte[] key, string? ownerPassword) =>
        data.SaveSecret(Saved, $"{Convert.ToBase64String(key)} {ownerPassword}".TrimEnd());

    internal static void OpenWithPasswordOnly(DataFolder data) => data.DeleteSecret(Saved);

    /// <summary>The password KeyKnock made for the owner. null: the owner has one of their own.</summary>
    internal static string? SavedOwnerPassword(DataFolder data) =>
        OpensByItself(data) && data.LoadSecret(Saved).Split(' ') is [_, var password] ? password : null;

    /// <summary>The key when the store opens by itself. null: ask for the owner password.</summary>
    public static StoreKey? OpenSaved(DataFolder data)
    {
        if (!OpensByItself(data)) return null;
        try { return Load(data).With(Convert.FromBase64String(data.LoadSecret(Saved).Split(' ')[0])); }
        catch (Exception x) when (x is InvalidDataException or CryptographicException or FormatException)
        {
            Log.Warn("The saved key does not open the store, KeyKnock asks for the owner password: " + x.Message);
            return null;
        }
    }

    StoreKey With(byte[] key) => new(key, Encoding.UTF8.GetString(Aes.Decrypt(key, Seal, Bound) ?? throw new InvalidDataException("The locks of the store are damaged.")));
}

/// <summary>AES-256-GCM: nonce, tag, encrypted bytes.</summary>
static class Aes
{
    const int NonceSize = 12, TagSize = 16;

    /// <param name="bound">Not encrypted, but the result opens only together with it.</param>
    public static byte[] Encrypt(byte[] key, byte[] plain, byte[] bound)
    {
        var result = new byte[NonceSize + TagSize + plain.Length];
        RandomNumberGenerator.Fill(result.AsSpan(0, NonceSize));
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(result.AsSpan(0, NonceSize), plain, result.AsSpan(NonceSize + TagSize), result.AsSpan(NonceSize, TagSize), bound);
        return result;
    }

    /// <summary>null: another key, or the data was changed.</summary>
    public static byte[]? Decrypt(byte[] key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> bound)
    {
        if (data.Length < NonceSize + TagSize) return null;
        var plain = new byte[data.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        try { aes.Decrypt(data[..NonceSize], data[(NonceSize + TagSize)..], data.Slice(NonceSize, TagSize), plain, bound); }
        catch (AuthenticationTagMismatchException) { return null; }
        return plain;
    }
}
