using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Fidelir.Tsa;

/// <summary>Public key metadata; the key itself is imported per verification (thread-safe, no shared state).</summary>
internal sealed record PubKey(byte[] Spki, string? Family, string? Curve, int RsaBits, string Description);

internal static class Sig
{
    /// <summary>(key family, bound hash or null) of an allowed signature algorithm OID.</summary>
    public static (string Family, HashSpec? Hash)? ByOid(string oid) => oid switch
    {
        Oid.RsaEncryption => ("rsa", null),
        Oid.RsaSha256 => ("rsa", HashSpec.Sha256),
        Oid.RsaSha384 => ("rsa", HashSpec.Sha384),
        Oid.RsaSha512 => ("rsa", HashSpec.Sha512),
        Oid.EcdsaSha256 => ("ec", HashSpec.Sha256),
        Oid.EcdsaSha384 => ("ec", HashSpec.Sha384),
        Oid.EcdsaSha512 => ("ec", HashSpec.Sha512),
        _ => null,
    };

    /// <summary>Hash-bound SHA-256/384/512 RSA or ECDSA signature algorithm.</summary>
    public static (string Family, HashSpec Hash)? Bound(string oid) =>
        ByOid(oid) is { Hash: not null } a ? (a.Family, a.Hash) : null;

    public static bool VerifyRaw(PubKey key, string family, HashSpec h, byte[] data, byte[] sig)
    {
        if (key.Family != family) return false;
        byte[] digest = h.Digest(data);
        try
        {
            if (family == "rsa")
            {
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(key.Spki, out _);
                return rsa.VerifyHash(digest, sig, h.Algorithm, RSASignaturePadding.Pkcs1);
            }
            if (key.Curve is not (Oid.P256 or Oid.P384 or Oid.P521)) return false;
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(key.Spki, out _);
            return ec.VerifyHash(digest, sig, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

internal sealed record Ext(string Oid, bool Critical, byte[] Value);

internal sealed class Cert
{
    public const int KuDigitalSignature = 0, KuContentCommitment = 1, KuKeyCertSign = 5, KuCrlSign = 6;

    public required byte[] Raw { get; init; }
    public required byte[] Tbs { get; init; }
    public required BigInteger Serial { get; init; }
    public required string SigAlg { get; init; }
    public required byte[] Signature { get; init; }
    public required byte[] Issuer { get; init; }
    public required byte[] Subject { get; init; }
    public required byte[] Spki { get; init; }
    public required byte[] SpkiBits { get; init; }
    public required PubKey Key { get; init; }
    public required DateTime NotBefore { get; init; }
    public required DateTime NotAfter { get; init; }
    public List<Ext> Exts { get; } = new();
    public (bool Ca, long? PathLen)? BasicConstraints { get; private set; }
    public byte[]? KeyUsage { get; private set; }
    public List<string>? Eku { get; private set; }
    public byte[]? Ski { get; private set; }
    public List<string> AiaOcsp { get; } = new();
    public List<string> AiaCaIssuers { get; } = new();
    public List<string> CrlDps { get; } = new();

    private static PubKey ParseKey(List<Node> alg, byte[] spki, byte[] bits)
    {
        string oid = alg[0].Oid("SubjectPublicKeyInfo.algorithm");
        if (oid == Oid.RsaEncryption)
        {
            var k = Der.ReadOne(bits, "RSAPublicKey").Seq("RSAPublicKey");
            if (k.Count != 2) throw Der.Fail("RSAPublicKey: malformed");
            var n = Der.ToBig(k[0].Int("RSAPublicKey.modulus"));
            k[1].Int("RSAPublicKey.publicExponent");
            int bitLen = n.Sign > 0 ? (int)n.GetBitLength() : 0;
            return new PubKey(spki, "rsa", null, bitLen, "RSA");
        }
        if (oid == Oid.EcPublicKey)
        {
            string curve = alg.Count > 1 ? alg[1].Oid("ECParameters") : "";
            if (curve is Oid.P256 or Oid.P384 or Oid.P521)
            {
                try
                {
                    using var ec = ECDsa.Create();
                    ec.ImportSubjectPublicKeyInfo(spki, out _);
                }
                catch (CryptographicException)
                {
                    throw Der.Fail($"invalid EC public key for curve {curve}");
                }
            }
            return new PubKey(spki, "ec", curve, 0, curve);
        }
        return new PubKey(spki, null, null, 0, oid);
    }

    private static IEnumerable<string> Uris(IEnumerable<Node> names) =>
        names.Where(g => g.IsCtx(6) && !g.Constructed).Select(g => Encoding.Latin1.GetString(g.Body));

    public static Cert Parse(byte[] der)
    {
        var top = Der.ReadOne(der, "Certificate").Seq("Certificate");
        if (top.Count != 3) throw Der.Fail("Certificate: malformed");
        var tbs = top[0].Seq("TBSCertificate");
        int i = tbs.Count > 0 && tbs[0].IsCtx(0) ? 1 : 0;
        if (tbs.Count < i + 6) throw Der.Fail("TBSCertificate: missing fields");
        var validity = tbs[i + 3].Seq("Validity");
        if (validity.Count != 2) throw Der.Fail("Validity: malformed");
        tbs[i + 2].Seq("issuer");
        tbs[i + 4].Seq("subject");
        var spki = tbs[i + 5].Seq("SubjectPublicKeyInfo");
        if (spki.Count != 2) throw Der.Fail("SubjectPublicKeyInfo: malformed");
        var alg = spki[0].Seq("SubjectPublicKeyInfo.algorithm");
        if (alg.Count == 0) throw Der.Fail("SubjectPublicKeyInfo.algorithm: malformed");
        byte[] spkiBits = spki[1].Bits("subjectPublicKey");
        var c = new Cert
        {
            Raw = (byte[])der.Clone(),
            Tbs = top[0].Full,
            Serial = Der.ToBig(tbs[i].Int("serialNumber")),
            SigAlg = top[1].AlgOid("Certificate.signatureAlgorithm"),
            Signature = top[2].Bits("Certificate.signature"),
            Issuer = tbs[i + 2].Full,
            Subject = tbs[i + 4].Full,
            Spki = tbs[i + 5].Full,
            SpkiBits = spkiBits,
            Key = ParseKey(alg, tbs[i + 5].Full, spkiBits),
            NotBefore = Der.ParseTime(validity[0], "notBefore"),
            NotAfter = Der.ParseTime(validity[1], "notAfter"),
        };
        foreach (var n in tbs.Skip(i + 6))
        {
            if (n.IsCtx(3))
            {
                foreach (var e in n.Explicit("extensions").Seq("Extensions"))
                {
                    var f = e.Seq("Extension");
                    if (f.Count is < 2 or > 3) throw Der.Fail("Extension: malformed");
                    string oid = f[0].Oid("Extension.extnID");
                    bool critical = f.Count == 3 && f[1].Boolean("Extension.critical");
                    byte[] value = f[^1].Octets("Extension.extnValue");
                    if (c.Exts.Any(x => x.Oid == oid)) throw Der.Fail($"certificate contains duplicate extension {oid}");
                    c.Exts.Add(new Ext(oid, critical, value));
                }
            }
            else if (!n.IsCtx(1) && !n.IsCtx(2))
            {
                throw Der.Fail("TBSCertificate: unexpected field");
            }
        }
        c.DecodeExtensions();
        return c;
    }

    private void DecodeExtensions()
    {
        foreach (var e in Exts)
        {
            var v = Der.ReadOne(e.Value, e.Oid);
            switch (e.Oid)
            {
                case Oid.ExtBasicConstraints:
                    bool ca = false;
                    long? path = null;
                    foreach (var n in v.Seq("BasicConstraints"))
                    {
                        if (n.IsUniv(Node.TBoolean)) ca = n.Boolean("BasicConstraints.cA");
                        else if (n.IsUniv(Node.TInteger))
                        {
                            var p = Der.ToBig(n.Body);
                            if (p.Sign < 0 || p > uint.MaxValue) throw Der.Fail("BasicConstraints: invalid pathLenConstraint");
                            path = (long)p;
                        }
                        else throw Der.Fail("BasicConstraints: malformed");
                    }
                    BasicConstraints = (ca, path);
                    break;
                case Oid.ExtKeyUsage:
                    if (!v.IsUniv(Node.TBitString) || v.Constructed || v.Body.Length == 0) throw Der.Fail("KeyUsage: malformed");
                    KeyUsage = v.Body[1..];
                    break;
                case Oid.ExtEku:
                    Eku = v.Seq("ExtendedKeyUsage").Select(n => n.Oid("KeyPurposeId")).ToList();
                    break;
                case Oid.ExtSki:
                    Ski = v.Octets("SubjectKeyIdentifier");
                    break;
                case Oid.ExtAia:
                    foreach (var ad in v.Seq("AuthorityInfoAccess"))
                    {
                        var k = ad.Seq("AccessDescription");
                        if (k.Count != 2) throw Der.Fail("AccessDescription: malformed");
                        string method = k[0].Oid("accessMethod");
                        if (method == Oid.AdOcsp) AiaOcsp.AddRange(Uris(k.Skip(1)));
                        else if (method == Oid.AdCaIssuers) AiaCaIssuers.AddRange(Uris(k.Skip(1)));
                    }
                    break;
                case Oid.ExtCdp:
                    foreach (var dp in v.Seq("CRLDistributionPoints"))
                        foreach (var f in dp.Seq("DistributionPoint"))
                            if (f.IsCtx(0))
                                foreach (var name in f.Children("distributionPoint"))
                                    if (name.IsCtx(0)) CrlDps.AddRange(Uris(name.Children("fullName")));
                    break;
            }
        }
    }

    public Ext? GetExt(string oid) => Exts.FirstOrDefault(e => e.Oid == oid);

    /// <summary>null when KeyUsage is absent.</summary>
    public bool? HasKu(int bit) => KeyUsage is null ? null : Der.BitAt(KeyUsage, bit);

    public bool IsCa => BasicConstraints is { Ca: true };

    public bool ValidAt(DateTime t) => t >= NotBefore && t <= NotAfter;

    /// <summary>Byte-exact name match plus a SHA-256/384/512 RSA/ECDSA signature by the parent key.</summary>
    public bool IssuedBy(Cert parent) =>
        Issuer.AsSpan().SequenceEqual(parent.Subject)
        && Sig.Bound(SigAlg) is { } a
        && Sig.VerifyRaw(parent.Key, a.Family, a.Hash, Tbs, Signature);

    /// <summary>DER certificate, or the first CERTIFICATE block of a PEM document.</summary>
    public static Cert ParseAuto(byte[] raw)
    {
        if (Der.Contains(raw, "-----BEGIN"))
        {
            var blocks = Der.PemBlocks(raw, "CERTIFICATE");
            if (blocks.Count == 0) throw new FormatException("no CERTIFICATE PEM block");
            return Parse(blocks[0]);
        }
        return Parse(raw);
    }

    /// <summary>AIA caIssuers payload: PEM bundle, DER certificate, or PKCS#7 certs-only SignedData.</summary>
    public static List<Cert> ParseBundle(byte[] raw)
    {
        if (Der.Contains(raw, "-----BEGIN CERTIFICATE-----"))
            return Der.PemBlocks(raw, "CERTIFICATE").Select(Parse).ToList();
        try
        {
            return new List<Cert> { Parse(raw) };
        }
        catch (VerificationException certErr)
        {
            SignedData sd;
            try
            {
                sd = SignedData.Parse(raw);
            }
            catch (VerificationException)
            {
                throw certErr;
            }
            return sd.Certificates.Select(Parse).ToList();
        }
    }
}
