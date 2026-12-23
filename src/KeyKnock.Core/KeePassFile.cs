using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace KeyKnock;

/// <param name="Groups">From the outside in.</param>
/// <param name="Fields">KeePass's own are Title, UserName, Password, URL and Notes.</param>
public sealed record KeePassEntry(string[] Groups, IReadOnlyDictionary<string, string> Fields);

/// <summary>
/// Writes a KeePass file, format KDBX 4.0 (https://keepass.info/help/kb/kdbx.html): AES-256, Argon2id with the numbers of
/// <see cref="KeyLock"/>. Reads back only what it wrote, as a check. The ciphers are those of .NET and BouncyCastle.
/// </summary>
public static class KeePassFile
{
    const uint Mark1 = 0x9AA2D903, Mark2 = 0xB54BFB67, Version = 0x00040000;
    static readonly byte[] Aes256 = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF"), Argon2id = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");
    static readonly HashSet<string> Open = ["Title", "UserName", "URL", "Notes"];
    const int BlockSize = 1024 * 1024;

    enum Header : byte { End = 0, Cipher = 2, Compression = 3, Seed = 4, Iv = 7, Kdf = 11 }

    public static byte[] Write(string name, string password, IEnumerable<KeePassEntry> entries, DateTimeOffset time)
    {
        byte[] seed = RandomNumberGenerator.GetBytes(32), iv = RandomNumberGenerator.GetBytes(16), stream = RandomNumberGenerator.GetBytes(64);
        var kdf = KeyLock.Fresh();
        var file = new MemoryStream();
        file.Write([.. Number(Mark1), .. Number(Mark2), .. Number(Version)]);
        void Field(Header id, byte[] value) => file.Write([(byte)id, .. Number((uint)value.Length), .. value]);
        Field(Header.Cipher, Aes256);
        Field(Header.Compression, Number(1)); // gzip
        Field(Header.Seed, seed);
        Field(Header.Iv, iv);
        Field(Header.Kdf, Kdf(kdf));
        Field(Header.End, "\r\n\r\n"u8.ToArray());

        var header = file.ToArray();
        var (key, mac) = Keys(kdf, password, seed);
        file.Write(SHA256.HashData(header));
        file.Write(HMACSHA256.HashData(BlockKey(mac, ulong.MaxValue), header));

        var plain = new MemoryStream();
        using (var zip = new GZipStream(plain, CompressionLevel.Optimal, leaveOpen: true))
        {
            // inner header: the values are encrypted once more inside the text (3: ChaCha20)
            zip.Write([1, .. Number(4), .. Number(3), 2, .. Number(64), .. stream, 0, .. Number(0)]);
            zip.Write(Text(name, entries, time, new Inner(stream)));
        }
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = key;
        var content = aes.EncryptCbc(plain.ToArray(), iv);
        var index = 0ul;
        for (var at = 0; at < content.Length; at += BlockSize) Block(content[at..Math.Min(content.Length, at + BlockSize)]);
        Block([]);
        return file.ToArray();

        void Block(byte[] bytes)
        {
            file.Write(BlockMac(mac, index++, bytes));
            file.Write([.. Number((uint)bytes.Length), .. bytes]);
        }
    }

    /// <summary>The entries of a file made by <see cref="Write"/>.</summary>
    /// <exception cref="InvalidDataException">Another password, or a damaged file.</exception>
    public static List<KeePassEntry> Read(byte[] file, string password)
    {
        try
        {
            var at = 0;
            byte[] Take(int count) { var part = file.AsSpan(at, count).ToArray(); at += count; return part; }
            uint Int() => BinaryPrimitives.ReadUInt32LittleEndian(Take(4));
            if ((Int(), Int(), Int()) != (Mark1, Mark2, Version)) throw new InvalidDataException("This is not a KeePass file of KeyKnock.");
            var fields = new Dictionary<Header, byte[]>();
            for (Header id; !fields.ContainsKey(Header.End);) { id = (Header)Take(1)[0]; fields[id] = Take((int)Int()); }
            if (!fields[Header.Cipher].AsSpan().SequenceEqual(Aes256)) throw new InvalidDataException("This is not a KeePass file of KeyKnock.");
            var header = file[..at];
            Same(Take(32), SHA256.HashData(header));
            var (key, mac) = Keys(Kdf(fields[Header.Kdf]), password, fields[Header.Seed]);
            Same(Take(32), HMACSHA256.HashData(BlockKey(mac, ulong.MaxValue), header));

            var content = new MemoryStream();
            for (var index = 0ul; ; index++)
            {
                var sum = Take(32);
                var block = Take((int)Int());
                Same(sum, BlockMac(mac, index, block));
                if (block.Length == 0) break;
                content.Write(block);
            }
            using var aes = System.Security.Cryptography.Aes.Create();
            aes.Key = key;
            using var zip = new GZipStream(new MemoryStream(aes.DecryptCbc(content.ToArray(), fields[Header.Iv])), CompressionMode.Decompress);
            var plain = new MemoryStream();
            zip.CopyTo(plain);

            (file, at) = (plain.ToArray(), 0);
            byte[] stream = [];
            for (byte id = 255; id != 0;) { id = Take(1)[0]; var value = Take((int)Int()); if (id == 2) stream = value; }
            return Entries(file[at..], new Inner(stream));
        }
        catch (Exception x) when (x is ArgumentException or CryptographicException or XmlException or FormatException or KeyNotFoundException or NullReferenceException) { throw new InvalidDataException("The KeePass file is damaged.", x); }
    }

    static void Same(byte[] a, byte[] b)
    {
        if (!CryptographicOperations.FixedTimeEquals(a, b)) throw new InvalidDataException("Another password, or the KeePass file is damaged.");
    }

    // ---- keys ----------------------------------------------------------------------------------

    static (byte[] Key, byte[] Mac) Keys(KeyLock kdf, string password, byte[] seed)
    {
        // KeePass stretches the hash of the hash of the password: a password is one of several possible parts of its key
        var stretched = kdf.Stretch(SHA256.HashData(SHA256.HashData(Encoding.UTF8.GetBytes(password))));
        return (SHA256.HashData([.. seed, .. stretched]), SHA512.HashData([.. seed, .. stretched, 1]));
    }

    static byte[] BlockKey(byte[] mac, ulong index) => SHA512.HashData([.. Number(index), .. mac]);
    static byte[] BlockMac(byte[] mac, ulong index, byte[] block) => HMACSHA256.HashData(BlockKey(mac, index), (byte[])[.. Number(index), .. Number((uint)block.Length), .. block]);

    /// <summary>The cipher of the values inside the text. It runs on from one value to the next, in the order of the file.</summary>
    sealed class Inner
    {
        readonly ChaCha7539Engine _cipher = new();
        public Inner(byte[] key)
        {
            var hash = SHA512.HashData(key);
            _cipher.Init(true, new ParametersWithIV(new KeyParameter(hash, 0, 32), hash, 32, 12));
        }
        public byte[] Run(byte[] bytes) { var result = new byte[bytes.Length]; _cipher.ProcessBytes(bytes, 0, bytes.Length, result, 0); return result; }
    }

    // ---- the numbers of Argon2, in KeePass's "variant dictionary" --------------------------------

    static byte[] Kdf(KeyLock l)
    {
        byte[] Item(byte type, string key, byte[] value) => [type, .. Number((uint)key.Length), .. Encoding.ASCII.GetBytes(key), .. Number((uint)value.Length), .. value];
        return [0, 1, .. Item(0x42, "$UUID", Argon2id), .. Item(0x42, "S", l.Salt), .. Item(4, "P", Number((uint)l.Lanes)), .. Item(5, "M", Number((ulong)l.MemoryKb * 1024)),
            .. Item(5, "I", Number((ulong)l.Iterations)), .. Item(4, "V", Number(0x13u)), 0];
    }

    static KeyLock Kdf(byte[] bytes)
    {
        var items = new Dictionary<string, byte[]>();
        for (var at = 2; bytes[at] != 0;)
        {
            byte[] Part() { var n = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(at)); at += 4 + n; return bytes[(at - n)..at]; }
            at++;
            items[Encoding.ASCII.GetString(Part())] = Part();
        }
        if (!items["$UUID"].AsSpan().SequenceEqual(Argon2id)) throw new InvalidDataException("This is not a KeePass file of KeyKnock.");
        return new("", (int)(BinaryPrimitives.ReadUInt64LittleEndian(items["M"]) / 1024), (int)BinaryPrimitives.ReadUInt64LittleEndian(items["I"]), (int)BinaryPrimitives.ReadUInt32LittleEndian(items["P"]), items["S"], []);
    }

    static byte[] Number(uint n) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, n); return b; }
    static byte[] Number(ulong n) { var b = new byte[8]; BinaryPrimitives.WriteUInt64LittleEndian(b, n); return b; }

    // ---- the text ------------------------------------------------------------------------------

    static byte[] Text(string name, IEnumerable<KeePassEntry> entries, DateTimeOffset time, Inner cipher)
    {
        // seconds since the year 1
        var now = Convert.ToBase64String(Number((ulong)(time.UtcTicks / TimeSpan.TicksPerSecond)));
        XElement Id() => new("UUID", Convert.ToBase64String(Guid.NewGuid().ToByteArray()));
        XElement Times() => new("Times", new XElement("CreationTime", now), new XElement("LastModificationTime", now), new XElement("LastAccessTime", now),
            new XElement("ExpiryTime", now), new XElement("Expires", "False"), new XElement("UsageCount", "0"), new XElement("LocationChanged", now));
        XElement Group(string title) => new("Group", Id(), new XElement("Name", Clean(title)), Times(), new XElement("IsExpanded", "True"));

        var root = Group(name);
        foreach (var entry in entries)
        {
            var group = root;
            foreach (var title in entry.Groups)
            {
                var next = group.Elements("Group").FirstOrDefault(g => (string?)g.Element("Name") == Clean(title));
                if (next == null) group.Add(next = Group(title));
                group = next;
            }
            var e = new XElement("Entry", Id(), Times());
            foreach (var (key, value) in entry.Fields)
                e.Add(new XElement("String", new XElement("Key", Clean(key)), Open.Contains(key) && IsPlain(value) ? new XElement("Value", value)
                    : new XElement("Value", new XAttribute("Protected", "True"), new XText(value))));
            // a reader wants the entries of a group before the groups in it
            if (group.Elements("Group").FirstOrDefault() is { } first) first.AddBeforeSelf(e); else group.Add(e);
        }
        var file = new XElement("KeePassFile",
            new XElement("Meta", new XElement("Generator", "KeyKnock"), new XElement("DatabaseName", Clean(name)), new XElement("DatabaseNameChanged", now),
                new XElement("MemoryProtection", new XElement("ProtectTitle", "False"), new XElement("ProtectUserName", "False"), new XElement("ProtectPassword", "True"), new XElement("ProtectURL", "False"), new XElement("ProtectNotes", "False")),
                new XElement("RecycleBinEnabled", "False")),
            new XElement("Root", root));
        // The cipher follows the order of the file, so the values are encrypted when everything is in its place.
        foreach (var value in file.Descendants("Value").Where(v => v.Attribute("Protected") != null))
            value.Value = Convert.ToBase64String(cipher.Run(Encoding.UTF8.GetBytes(value.Value)));
        var text = new MemoryStream();
        using (var writer = XmlWriter.Create(text, new XmlWriterSettings { Encoding = new UTF8Encoding(false), NewLineHandling = NewLineHandling.Entitize })) file.Save(writer);
        return text.ToArray();
    }

    static List<KeePassEntry> Entries(byte[] text, Inner cipher)
    {
        var file = XElement.Load(new MemoryStream(text), LoadOptions.PreserveWhitespace);
        foreach (var value in file.Descendants("Value").Where(v => v.Attribute("Protected") != null))
            value.Value = Encoding.UTF8.GetString(cipher.Run(Convert.FromBase64String(value.Value)));
        var root = file.Element("Root")!.Element("Group")!;
        return [.. root.Descendants("Entry").Select(e => new KeePassEntry(
            [.. e.Ancestors("Group").TakeWhile(g => g != root).Reverse().Select(g => g.Element("Name")!.Value)],
            e.Elements("String").ToDictionary(s => s.Element("Key")!.Value, s => s.Element("Value")!.Value)))];
    }

    // What XML can not hold, such as a zero byte. A value with it goes the way of a protected one, a name is written like \u0000.
    static bool IsPlain(string text) { try { XmlConvert.VerifyXmlChars(text); return true; } catch (XmlException) { return false; } }
    internal static string Clean(string text) => IsPlain(text) ? text : string.Concat(text.Select(c => XmlConvert.IsXmlChar(c) ? c.ToString() : $"\\u{(int)c:x4}"));
}
