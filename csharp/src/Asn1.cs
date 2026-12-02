using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Fidelir.Tsa;

/// <summary>A cryptographic / structural / policy failure.</summary>
internal sealed class VerificationException : Exception
{
    public VerificationException(string message) : base(message) { }
}

/// <summary>A failure reading the caller's input stream.</summary>
internal sealed class InputReadException : Exception
{
    public InputReadException(string message) : base(message) { }
}

/// <summary>One DER element: full encoding, content octets, class, constructed bit and tag number.</summary>
internal sealed class Node
{
    public const int Universal = 0;
    public const int Context = 2;
    public const int TBoolean = 1, TInteger = 2, TBitString = 3, TOctetString = 4, TOid = 6, TEnumerated = 10;
    public const int TUtcTime = 23, TGeneralizedTime = 24, TSequence = 16, TSet = 17;

    public required byte[] Full { get; init; }
    public required byte[] Body { get; init; }
    public int Class { get; init; }
    public bool Constructed { get; init; }
    public int Tag { get; init; }

    public bool IsUniv(int tag) => Class == Universal && Tag == tag;
    public bool IsCtx(int tag) => Class == Context && Tag == tag;

    public List<Node> Children(string what)
    {
        if (!Constructed) throw Der.Fail($"{what}: expected a constructed element");
        var output = new List<Node>();
        int p = 0;
        while (p < Body.Length)
        {
            var (n, next) = Der.ReadTlv(Body, p, what);
            output.Add(n);
            p = next;
        }
        return output;
    }

    public List<Node> Seq(string what)
    {
        if (!IsUniv(TSequence) || !Constructed) throw Der.Fail($"{what}: unexpected ASN.1 element");
        return Children(what);
    }

    public List<Node> Set(string what)
    {
        if (!IsUniv(TSet) || !Constructed) throw Der.Fail($"{what}: unexpected ASN.1 element");
        return Children(what);
    }

    public string Oid(string what)
    {
        if (!IsUniv(TOid) || Constructed) throw Der.Fail($"{what}: expected OBJECT IDENTIFIER");
        return Der.DecodeOid(Body) ?? throw Der.Fail($"{what}: invalid OBJECT IDENTIFIER");
    }

    public byte[] Int(string what)
    {
        if (!IsUniv(TInteger) || Constructed || Body.Length == 0) throw Der.Fail($"{what}: expected INTEGER");
        return Body;
    }

    public byte[] Octets(string what)
    {
        if (!IsUniv(TOctetString) || Constructed) throw Der.Fail($"{what}: expected OCTET STRING");
        return Body;
    }

    public byte[] Bits(string what)
    {
        if (!IsUniv(TBitString) || Constructed || Body.Length == 0 || Body[0] != 0) throw Der.Fail($"{what}: expected BIT STRING");
        return Body[1..];
    }

    public bool Boolean(string what)
    {
        if (Constructed || Body.Length != 1) throw Der.Fail($"{what}: expected BOOLEAN");
        return Body[0] != 0;
    }

    public string AlgOid(string what)
    {
        var kids = Seq(what);
        if (kids.Count is < 1 or > 2) throw Der.Fail($"{what}: malformed AlgorithmIdentifier");
        return kids[0].Oid(what);
    }

    public Node Explicit(string what)
    {
        var kids = Children(what);
        if (kids.Count != 1) throw Der.Fail($"{what}: malformed explicit tag");
        return kids[0];
    }
}

internal static class Der
{
    public static VerificationException Fail(string message) => new(message);

    // ── Strict DER (docs/sdk-contract.md §6) ────────────────────────────────

    private static readonly HashSet<int> UniversalPrimitive = new() { 1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30 };

    private static VerificationException DerFail(string reason, int off) => new($"Non-DER encoding: {reason} at offset {off}");

    private static int ElementEnd(byte[] b, int off)
    {
        int p = off + 1;
        if ((b[off] & 0x1f) == 0x1f)
        {
            while ((b[p] & 0x80) != 0) p++;
            p++;
        }
        int l = b[p++];
        if ((l & 0x80) != 0)
        {
            int n = l & 0x7f;
            l = 0;
            for (int i = 0; i < n; i++) l = (l << 8) | b[p + i];
            p += n;
        }
        return p + l;
    }

    private static void Walk(byte[] b, int off, int end, int depth)
    {
        while (off < end)
        {
            int start = off;
            int tag = b[off++];
            if ((tag & 0x1f) == 0x1f)
            {
                bool first = true;
                long num = 0;
                while (true)
                {
                    if (off >= end) throw DerFail("truncated", start);
                    int c = b[off++];
                    if (first && c == 0x80) throw DerFail("non-minimal tag", start);
                    first = false;
                    num = (num << 7) | (uint)(c & 0x7f);
                    if (num > 1 << 28) throw DerFail("truncated", start);
                    if ((c & 0x80) == 0) break;
                }
                if (num < 31) throw DerFail("non-minimal tag", start);
            }
            if (off >= end) throw DerFail("truncated", start);
            long l = b[off++];
            if (l == 0x80) throw DerFail("indefinite length", start);
            if ((l & 0x80) != 0)
            {
                int n = (int)(l & 0x7f);
                if (n > 4 || off + n > end) throw DerFail("truncated", start);
                if (b[off] == 0) throw DerFail("non-minimal length", start);
                l = 0;
                for (int i = 0; i < n; i++) l = (l << 8) | b[off + i];
                off += n;
                if (l < 0x80) throw DerFail("non-minimal length", start);
            }
            if (l > end - off) throw DerFail("truncated", start);
            int len = (int)l;
            bool constructed = (tag & 0x20) != 0;
            bool universal = (tag & 0xc0) == 0;
            int number = tag & 0x1f;
            if (universal && constructed && UniversalPrimitive.Contains(number)) throw DerFail("constructed primitive type", start);
            if (universal && !constructed)
            {
                if (number == 1 && (len != 1 || (b[off] != 0x00 && b[off] != 0xff))) throw DerFail("invalid BOOLEAN", start);
                if (number is 2 or 10)
                {
                    if (len == 0) throw DerFail("invalid INTEGER", start);
                    if (len > 1 && ((b[off] == 0x00 && b[off + 1] < 0x80) || (b[off] == 0xff && b[off + 1] >= 0x80)))
                        throw DerFail("non-minimal INTEGER", start);
                }
            }
            if (constructed)
            {
                if (depth + 1 > FidelirTsa.MaxDerDepth) throw DerFail("nesting too deep", start);
                Walk(b, off, off + len, depth + 1);
                if (tag == 0x31)
                {
                    int prevStart = -1, prevEnd = -1;
                    for (int p = off; p < off + len;)
                    {
                        int nxt = ElementEnd(b, p);
                        if (prevStart >= 0 && b.AsSpan(prevStart, prevEnd - prevStart).SequenceCompareTo(b.AsSpan(p, nxt - p)) > 0)
                            throw DerFail("SET OF not sorted", start);
                        prevStart = p;
                        prevEnd = nxt;
                        p = nxt;
                    }
                }
            }
            off += len;
        }
    }

    public static void AssertStrict(byte[] b)
    {
        if (b.Length == 0) throw DerFail("truncated", 0);
        Walk(b, 0, b.Length, 0);
        int end = ElementEnd(b, 0);
        if (end != b.Length) throw DerFail("trailing bytes", end);
    }

    // ── Reader ──────────────────────────────────────────────────────────────

    public static (Node Node, int Next) ReadTlv(byte[] b, int start, string what)
    {
        VerificationException Bad() => Fail($"{what}: malformed DER");
        int p = start;
        if (p >= b.Length) throw Bad();
        int first = b[p++];
        int tag = first & 0x1f;
        if (tag == 0x1f)
        {
            tag = 0;
            while (true)
            {
                if (p >= b.Length || tag > 1 << 24) throw Bad();
                int c = b[p++];
                tag = (tag << 7) | (c & 0x7f);
                if ((c & 0x80) == 0) break;
            }
        }
        if (p >= b.Length) throw Bad();
        long len = b[p++];
        if ((len & 0x80) != 0)
        {
            int n = (int)(len & 0x7f);
            if (n == 0 || n > 4 || p + n > b.Length) throw Bad();
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | b[p + i];
            p += n;
        }
        if (len > b.Length - p) throw Bad();
        int end = p + (int)len;
        var node = new Node
        {
            Full = b[start..end],
            Body = b[p..end],
            Class = first >> 6,
            Constructed = (first & 0x20) != 0,
            Tag = tag,
        };
        return (node, end);
    }

    public static Node ReadOne(byte[] b, string what)
    {
        var (n, end) = ReadTlv(b, 0, what);
        if (end != b.Length) throw Fail($"{what}: trailing data after DER element");
        return n;
    }

    public static bool BitAt(byte[] payload, int i) => i / 8 < payload.Length && (payload[i / 8] & (0x80 >> (i % 8))) != 0;

    public static string? DecodeOid(byte[] b)
    {
        if (b.Length == 0 || (b[^1] & 0x80) != 0) return null;
        var arcs = new List<System.Numerics.BigInteger>();
        System.Numerics.BigInteger v = 0;
        bool started = false;
        foreach (byte c in b)
        {
            if (!started && c == 0x80) return null;
            started = true;
            v = (v << 7) | (c & 0x7f);
            if ((c & 0x80) == 0)
            {
                arcs.Add(v);
                v = 0;
                started = false;
            }
        }
        var f = arcs[0];
        var sb = new StringBuilder();
        if (f < 40) sb.Append("0.").Append(f);
        else if (f < 80) sb.Append("1.").Append(f - 40);
        else sb.Append("2.").Append(f - 80);
        foreach (var a in arcs.Skip(1)) sb.Append('.').Append(a);
        return sb.ToString();
    }

    // ── Integers ────────────────────────────────────────────────────────────

    public static System.Numerics.BigInteger ToBig(byte[] twosComplement) =>
        new(twosComplement, isUnsigned: false, isBigEndian: true);

    public static string MagHex(System.Numerics.BigInteger abs)
    {
        if (abs.IsZero) return "0";
        string h = Convert.ToHexString(abs.ToByteArray(isUnsigned: true, isBigEndian: true)).ToLowerInvariant();
        return h.TrimStart('0') is { Length: > 0 } t ? t : "0";
    }

    /// <summary>Lower-case hex of an INTEGER, "-" prefixed when negative.</summary>
    public static string IntHex(System.Numerics.BigInteger v) => v.Sign < 0 ? "-" + MagHex(-v) : MagHex(v);

    public static string IntHex(byte[] twosComplement) => IntHex(ToBig(twosComplement));

    // ── Writer ──────────────────────────────────────────────────────────────

    public static byte[] Tlv(byte tag, params byte[][] parts)
    {
        int n = parts.Sum(p => p.Length);
        var ms = new MemoryStream();
        ms.WriteByte(tag);
        if (n < 0x80)
        {
            ms.WriteByte((byte)n);
        }
        else
        {
            var lb = new List<byte>();
            for (int x = n; x > 0; x >>= 8) lb.Insert(0, (byte)x);
            ms.WriteByte((byte)(0x80 | lb.Count));
            ms.Write(lb.ToArray());
        }
        foreach (var p in parts) ms.Write(p);
        return ms.ToArray();
    }

    public static byte[] Seq(params byte[][] parts) => Tlv(0x30, parts);

    public static byte[] UInt(System.Numerics.BigInteger v) => Tlv(0x02, v.ToByteArray(isUnsigned: false, isBigEndian: true));

    /// <summary>DER OBJECT IDENTIFIER from dotted notation, validating the arcs.</summary>
    public static byte[] EncodeOid(string dotted)
    {
        string[] parts = dotted.Split('.');
        if (parts.Length < 2) throw new FormatException("too few arcs");
        var arcs = new List<System.Numerics.BigInteger>();
        foreach (var p in parts)
        {
            if (p.Length == 0 || !p.All(char.IsAsciiDigit) || (p.Length > 1 && p[0] == '0'))
                throw new FormatException($"invalid arc '{p}'");
            arcs.Add(System.Numerics.BigInteger.Parse(p, CultureInfo.InvariantCulture));
        }
        if (arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39)) throw new FormatException("invalid first arcs");
        var body = new List<byte>();
        void Push(System.Numerics.BigInteger v)
        {
            var tmp = new List<byte> { (byte)(v & 0x7f) };
            v >>= 7;
            while (v > 0)
            {
                tmp.Insert(0, (byte)(0x80 | (int)(v & 0x7f)));
                v >>= 7;
            }
            body.AddRange(tmp);
        }
        Push(arcs[0] * 40 + arcs[1]);
        foreach (var a in arcs.Skip(2)) Push(a);
        return Tlv(0x06, body.ToArray());
    }

    // ── Times ───────────────────────────────────────────────────────────────

    private static bool AllDigits(string s) => s.Length > 0 && s.All(char.IsAsciiDigit);

    private static DateTime? FromParts(int y, int mo, int d, int h, int mi, int s)
    {
        if (mo is < 1 or > 12 || y < 1 || d < 1 || d > DateTime.DaysInMonth(y, mo) || h > 23 || mi > 59 || s > 59) return null;
        return new DateTime(y, mo, d, h, mi, s, DateTimeKind.Utc);
    }

    private static long FractionTicks(string f)
    {
        string t = (f.Length > 7 ? f[..7] : f).PadRight(7, '0');
        return long.Parse(t, CultureInfo.InvariantCulture);
    }

    private static int Num(string s, int start, int len) => int.Parse(s.AsSpan(start, len), CultureInfo.InvariantCulture);

    /// <summary>UTCTime / GeneralizedTime as used in certificates, CRLs and OCSP (UTC "Z" only).</summary>
    public static DateTime ParseTime(Node n, string what)
    {
        VerificationException Bad() => Fail($"{what}: invalid time");
        string s = Encoding.ASCII.GetString(n.Body);
        if (n.Constructed || !s.EndsWith('Z')) throw Bad();
        string core = s[..^1];
        if (n.IsUniv(Node.TUtcTime))
        {
            if (core.Length != 12 || !AllDigits(core)) throw Bad();
            int yy = Num(core, 0, 2);
            return FromParts(yy < 50 ? 2000 + yy : 1900 + yy, Num(core, 2, 2), Num(core, 4, 2), Num(core, 6, 2), Num(core, 8, 2), Num(core, 10, 2)) ?? throw Bad();
        }
        if (n.IsUniv(Node.TGeneralizedTime))
        {
            if (core.Length < 14 || !AllDigits(core[..14])) throw Bad();
            var t = FromParts(Num(core, 0, 4), Num(core, 4, 2), Num(core, 6, 2), Num(core, 8, 2), Num(core, 10, 2), Num(core, 12, 2)) ?? throw Bad();
            if (core.Length > 14)
            {
                if (core[14] != '.' || !AllDigits(core[15..])) throw Bad();
                t = t.AddTicks(FractionTicks(core[15..]));
            }
            return t;
        }
        throw Bad();
    }

    /// <summary>TSTInfo.genTime: ^\d{14}(\.\d*[1-9])?Z$ with a valid calendar date.</summary>
    public static DateTime ParseGenTime(Node n)
    {
        if (!n.IsUniv(Node.TGeneralizedTime) || n.Constructed) throw Fail("TSTInfo.genTime: expected GeneralizedTime");
        string s = Encoding.Latin1.GetString(n.Body);
        int len = s.Length;
        bool canonical = len >= 15 && AllDigits(s[..14]) && s[^1] == 'Z'
            && (len == 15 || (s[14] == '.' && len >= 17 && AllDigits(s[15..^1]) && s[^2] != '0'));
        if (!canonical)
            throw Fail($"Non-canonical genTime (must be YYYYMMDDHHMMSS[.f]Z without trailing zeros): \"{s}\"");
        var t = FromParts(Num(s, 0, 4), Num(s, 4, 2), Num(s, 6, 2), Num(s, 8, 2), Num(s, 10, 2), Num(s, 12, 2))
            ?? throw Fail($"Invalid calendar date in genTime \"{s}\"");
        if (len > 15) t = t.AddTicks(FractionTicks(s[15..^1]));
        return t;
    }

    public static string FmtMillis(DateTime t) => t.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
    public static string FmtSeconds(DateTime t) => t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    // ── PEM ─────────────────────────────────────────────────────────────────

    public static bool Contains(byte[] hay, string needle) => hay.AsSpan().IndexOf(Encoding.ASCII.GetBytes(needle)) >= 0;

    public static List<byte[]> PemBlocks(byte[] data, string label)
    {
        string text = Encoding.Latin1.GetString(data);
        string begin = $"-----BEGIN {label}-----", end = $"-----END {label}-----";
        var output = new List<byte[]>();
        int pos = 0;
        while ((pos = text.IndexOf(begin, pos, StringComparison.Ordinal)) >= 0)
        {
            int bodyStart = pos + begin.Length;
            int stop = text.IndexOf(end, bodyStart, StringComparison.Ordinal);
            if (stop < 0) throw new FormatException("unterminated PEM block");
            string b64 = new(text[bodyStart..stop].Where(c => !char.IsWhiteSpace(c)).ToArray());
            output.Add(Convert.FromBase64String(b64));
            pos = stop + end.Length;
        }
        return output;
    }

    // ── RFC 4514 (§10) ──────────────────────────────────────────────────────

    private static readonly Dictionary<string, string> ShortNames = new()
    {
        ["2.5.4.3"] = "CN", ["2.5.4.7"] = "L", ["2.5.4.8"] = "ST", ["2.5.4.10"] = "O", ["2.5.4.11"] = "OU", ["2.5.4.6"] = "C",
        ["2.5.4.9"] = "STREET", ["0.9.2342.19200300.100.1.25"] = "DC", ["0.9.2342.19200300.100.1.1"] = "UID",
    };

    private static string? DirectoryString(Node v)
    {
        if (v.Class != Node.Universal || v.Constructed) return null;
        try
        {
            return v.Tag switch
            {
                12 => new UTF8Encoding(false, true).GetString(v.Body),
                18 or 19 or 20 or 22 or 26 => Encoding.Latin1.GetString(v.Body),
                30 when v.Body.Length % 2 == 0 => new UnicodeEncoding(true, false, true).GetString(v.Body),
                28 when v.Body.Length % 4 == 0 => new UTF32Encoding(true, false, true).GetString(v.Body),
                _ => null,
            };
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static string EscapeDn(string s)
    {
        var sb = new StringBuilder();
        foreach (char c in s)
        {
            if (c is '\\' or '"' or '+' or ',' or ';' or '<' or '>') sb.Append('\\').Append(c);
            else if (c == '\0') sb.Append("\\00");
            else sb.Append(c);
        }
        string o = sb.ToString();
        if (o.StartsWith(' ') || o.StartsWith('#')) o = "\\" + o;
        if (o.EndsWith(' ') && !o.EndsWith("\\ ", StringComparison.Ordinal)) o = o[..^1] + "\\ ";
        return o;
    }

    public static string Rfc4514(byte[] nameDer)
    {
        var rdns = ReadOne(nameDer, "Name").Seq("Name");
        var output = new List<string>();
        for (int i = rdns.Count - 1; i >= 0; i--)
        {
            var parts = new List<string>();
            foreach (var atv in rdns[i].Set("RelativeDistinguishedName"))
            {
                var k = atv.Seq("AttributeTypeAndValue");
                if (k.Count != 2) throw Fail("AttributeTypeAndValue: malformed");
                string oid = k[0].Oid("AttributeType");
                string key = ShortNames.GetValueOrDefault(oid, oid);
                string? s = DirectoryString(k[1]);
                parts.Add(s is not null ? $"{key}={EscapeDn(s)}" : $"{key}=#{Convert.ToHexString(k[1].Full).ToLowerInvariant()}");
            }
            output.Add(string.Join("+", parts));
        }
        return string.Join(",", output);
    }
}

/// <summary>Allowed digest algorithms.</summary>
internal sealed record HashSpec(string Name, string Label, string OidValue, int Size, HashAlgorithmName Algorithm)
{
    public static readonly HashSpec Sha256 = new("sha256", "SHA-256", Oid.Sha256, 32, HashAlgorithmName.SHA256);
    public static readonly HashSpec Sha384 = new("sha384", "SHA-384", Oid.Sha384, 48, HashAlgorithmName.SHA384);
    public static readonly HashSpec Sha512 = new("sha512", "SHA-512", Oid.Sha512, 64, HashAlgorithmName.SHA512);
    private static readonly HashSpec[] All = { Sha256, Sha384, Sha512 };

    public static HashSpec? ByName(string? name) => All.FirstOrDefault(h => h.Name == name?.ToLowerInvariant());
    public static HashSpec? ByOid(string oid) => All.FirstOrDefault(h => h.OidValue == oid);

    public byte[] Digest(byte[] data) => Name switch
    {
        "sha384" => SHA384.HashData(data),
        "sha512" => SHA512.HashData(data),
        _ => SHA256.HashData(data),
    };

    /// <summary>Exactly one of data / stream / digest; the stream is read to EOF and never disposed.</summary>
    public async Task<byte[]> HashInputAsync(byte[]? data, Stream? stream, byte[]? digest, CancellationToken ct)
    {
        if (digest is not null) return (byte[])digest.Clone();
        if (data is not null) return Digest(data);
        using var h = IncrementalHash.CreateHash(Algorithm);
        var buf = new byte[64 * 1024];
        try
        {
            int n;
            while ((n = await stream!.ReadAsync(buf, ct).ConfigureAwait(false)) > 0) h.AppendData(buf, 0, n);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new InputReadException($"Cannot read input stream: {ex.Message}");
        }
        return h.GetHashAndReset();
    }
}
