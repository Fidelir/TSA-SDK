using System.Numerics;
using System.Text;

namespace Fidelir.Tsa;

internal sealed class TimeStampResp
{
    private static readonly (int Bit, string Name)[] FailInfoBits =
    {
        (0, "badAlg"), (2, "badRequest"), (5, "badDataFormat"), (14, "timeNotAvailable"), (15, "unacceptedPolicy"),
        (16, "unacceptedExtension"), (17, "addInfoNotAvailable"), (25, "systemFailure"),
    };

    public long Status { get; private init; }
    public List<string> StatusText { get; } = new();
    public List<string> FailInfo { get; } = new();
    public byte[]? Token { get; private set; }

    public static string StatusName(long s) => s switch
    {
        0 => "granted",
        1 => "grantedWithMods",
        2 => "rejection",
        3 => "waiting",
        4 => "revocationWarning",
        5 => "revocationNotification",
        _ => $"status({s})",
    };

    private static long SmallInt(byte[] b)
    {
        var v = Der.ToBig(b);
        return v > long.MaxValue ? long.MaxValue : v < long.MinValue ? long.MinValue : (long)v;
    }

    public static TimeStampResp Parse(byte[] b)
    {
        var kids = Der.ReadOne(b, "TimeStampResp").Seq("TimeStampResp");
        if (kids.Count is < 1 or > 2) throw Der.Fail("TimeStampResp: unexpected number of fields");
        var si = kids[0].Seq("PKIStatusInfo");
        if (si.Count < 1) throw Der.Fail("PKIStatusInfo: malformed");
        var r = new TimeStampResp { Status = SmallInt(si[0].Int("PKIStatusInfo.status")) };
        foreach (var n in si.Skip(1))
        {
            if (n.IsUniv(Node.TSequence))
            {
                foreach (var s in n.Children("PKIFreeText")) r.StatusText.Add(Encoding.UTF8.GetString(s.Body));
            }
            else if (n.IsUniv(Node.TBitString) && !n.Constructed && n.Body.Length > 0)
            {
                byte[] payload = n.Body[1..];
                foreach (var (bit, name) in FailInfoBits)
                    if (Der.BitAt(payload, bit)) r.FailInfo.Add(name);
            }
            else
            {
                throw Der.Fail("PKIStatusInfo: unexpected field");
            }
        }
        if (kids.Count == 2)
        {
            if (!kids[1].IsUniv(Node.TSequence)) throw Der.Fail("timeStampToken: unexpected ASN.1 element");
            r.Token = kids[1].Full;
        }
        return r;
    }

    internal static long ToLong(byte[] b) => SmallInt(b);
}

internal sealed record CmsAttr(string Type, List<Node> Values);

internal sealed class SignerInfo
{
    public byte[]? SidIssuer { get; private set; }
    public BigInteger? SidSerial { get; private set; }
    public byte[]? SidSki { get; private set; }
    public string DigestAlg { get; private set; } = "";
    /// <summary>signedAttrs re-tagged as SET (0x31), otherwise the exact received bytes.</summary>
    public byte[]? SignedAttrs { get; private set; }
    public List<CmsAttr> Attrs { get; } = new();
    public string SigAlg { get; private set; } = "";
    public byte[] Signature { get; private set; } = Array.Empty<byte>();

    public static SignerInfo Parse(Node v)
    {
        var kids = v.Seq("SignerInfo");
        int i = 0;
        Node Next(string err) => i < kids.Count ? kids[i++] : throw Der.Fail(err);
        var si = new SignerInfo();
        Next("SignerInfo: missing fields").Int("SignerInfo.version");
        var sid = Next("SignerInfo: missing fields");
        if (sid.IsUniv(Node.TSequence) && sid.Constructed)
        {
            var s = sid.Children("IssuerAndSerialNumber");
            if (s.Count != 2 || !s[0].IsUniv(Node.TSequence)) throw Der.Fail("IssuerAndSerialNumber: malformed");
            si.SidIssuer = s[0].Full;
            si.SidSerial = Der.ToBig(s[1].Int("IssuerAndSerialNumber.serialNumber"));
        }
        else if (sid.IsCtx(0) && !sid.Constructed)
        {
            si.SidSki = sid.Body;
        }
        else
        {
            throw Der.Fail("Unsupported SignerIdentifier type");
        }
        si.DigestAlg = Next("SignerInfo: missing fields").AlgOid("SignerInfo.digestAlgorithm");
        if (i < kids.Count && kids[i].IsCtx(0))
        {
            var sa = kids[i++];
            if (!sa.Constructed) throw Der.Fail("SignerInfo.signedAttrs: expected constructed [0]");
            var set = (byte[])sa.Full.Clone();
            set[0] = 0x31;
            si.SignedAttrs = set;
            foreach (var a in sa.Children("signedAttrs"))
            {
                var ak = a.Seq("Attribute");
                if (ak.Count != 2) throw Der.Fail("Attribute: malformed");
                si.Attrs.Add(new CmsAttr(ak[0].Oid("Attribute.type"), ak[1].Set("Attribute.values")));
            }
        }
        si.SigAlg = Next("SignerInfo: missing signatureAlgorithm").AlgOid("SignerInfo.signatureAlgorithm");
        si.Signature = Next("SignerInfo: missing signature").Octets("SignerInfo.signature");
        if (i < kids.Count && kids[i].IsCtx(1)) i++;
        if (i != kids.Count) throw Der.Fail("SignerInfo: unexpected trailing fields");
        return si;
    }
}

internal sealed class SignedData
{
    public string EContentType { get; private set; } = "";
    public byte[]? EContent { get; private set; }
    public List<byte[]> Certificates { get; } = new();
    public List<Node> SignerInfos { get; private set; } = new();

    public static SignedData Parse(byte[] der)
    {
        var ck = Der.ReadOne(der, "ContentInfo").Seq("ContentInfo");
        if (ck.Count != 2) throw Der.Fail("ContentInfo: unexpected number of fields");
        string ct = ck[0].Oid("ContentInfo.contentType");
        if (ct != Oid.SignedData) throw Der.Fail($"Token content is not CMS SignedData ({ct})");
        if (!ck[1].IsCtx(0) || !ck[1].Constructed) throw Der.Fail("ContentInfo.content: expected [0]");
        var wrapped = ck[1].Children("ContentInfo.content");
        if (wrapped.Count != 1) throw Der.Fail("ContentInfo.content: malformed");
        var kids = wrapped[0].Seq("SignedData");
        if (kids.Count < 4) throw Der.Fail("SignedData: missing fields");
        kids[0].Int("SignedData.version");
        kids[1].Set("SignedData.digestAlgorithms");
        var encap = kids[2].Seq("EncapsulatedContentInfo");
        if (encap.Count is < 1 or > 2) throw Der.Fail("EncapsulatedContentInfo: malformed");
        var sd = new SignedData { EContentType = encap[0].Oid("eContentType") };
        if (encap.Count == 2)
        {
            if (!encap[1].IsCtx(0) || !encap[1].Constructed) throw Der.Fail("eContent: expected [0]");
            var inner = encap[1].Children("eContent");
            if (inner.Count != 1) throw Der.Fail("eContent: malformed");
            sd.EContent = inner[0].Octets("eContent");
        }
        int i = 3;
        if (i < kids.Count && kids[i].IsCtx(0))
        {
            if (!kids[i].Constructed) throw Der.Fail("SignedData.certificates: expected constructed [0]");
            foreach (var c in kids[i].Children("SignedData.certificates"))
                if (c.IsUniv(Node.TSequence) && c.Constructed) sd.Certificates.Add(c.Full);
            i++;
        }
        if (i < kids.Count && kids[i].IsCtx(1)) i++;
        if (i != kids.Count - 1) throw Der.Fail("SignedData: unexpected trailing fields");
        sd.SignerInfos = kids[i].Set("SignedData.signerInfos");
        return sd;
    }
}

internal sealed record Accuracy(long Seconds, long Millis, long Micros)
{
    public static string Format(Accuracy? a)
    {
        if (a is null) return "unspecified";
        var parts = new List<string>();
        if (a.Seconds > 0) parts.Add($"{a.Seconds}s");
        if (a.Millis > 0) parts.Add($"{a.Millis}ms");
        if (a.Micros > 0) parts.Add($"{a.Micros}us");
        return parts.Count == 0 ? "unspecified" : string.Join(" ", parts);
    }
}

internal sealed class TstInfo
{
    public long Version { get; private init; }
    public string Policy { get; private init; } = "";
    public string ImprintAlg { get; private init; } = "";
    public byte[] HashedMessage { get; private init; } = Array.Empty<byte>();
    public BigInteger Serial { get; private init; }
    public DateTime GenTime { get; private init; }
    public Accuracy? Accuracy { get; private set; }
    public BigInteger? Nonce { get; private set; }

    public static TstInfo Parse(byte[] der)
    {
        var kids = Der.ReadOne(der, "TSTInfo").Seq("TSTInfo");
        if (kids.Count < 5) throw Der.Fail("TSTInfo: missing mandatory fields");
        var mi = kids[2].Seq("TSTInfo.messageImprint");
        if (mi.Count != 2) throw Der.Fail("TSTInfo.messageImprint: malformed");
        var t = new TstInfo
        {
            Version = TimeStampResp.ToLong(kids[0].Int("TSTInfo.version")),
            Policy = kids[1].Oid("TSTInfo.policy"),
            ImprintAlg = mi[0].AlgOid("messageImprint.hashAlgorithm"),
            HashedMessage = mi[1].Octets("messageImprint.hashedMessage"),
            Serial = Der.ToBig(kids[3].Int("TSTInfo.serialNumber")),
            GenTime = Der.ParseGenTime(kids[4]),
        };
        int stage = 0;
        foreach (var n in kids.Skip(5))
        {
            int s;
            if (n.IsUniv(Node.TSequence) && n.Constructed)
            {
                s = 1;
                long sec = 0, ms = 0, us = 0;
                foreach (var p in n.Children("TSTInfo.accuracy"))
                {
                    if (p.Body.Length == 0) throw Der.Fail("accuracy: empty INTEGER");
                    long x = TimeStampResp.ToLong(p.Body);
                    if (p.IsUniv(Node.TInteger)) sec = x;
                    else if (p.IsCtx(0) && !p.Constructed) ms = x;
                    else if (p.IsCtx(1) && !p.Constructed) us = x;
                    else throw Der.Fail("TSTInfo.accuracy: unexpected field");
                }
                t.Accuracy = new Accuracy(sec, ms, us);
            }
            else if (n.IsUniv(Node.TBoolean)) s = 2;
            else if (n.IsUniv(Node.TInteger))
            {
                s = 3;
                t.Nonce = Der.ToBig(n.Int("TSTInfo.nonce"));
            }
            else if (n.IsCtx(0)) s = 4;
            else if (n.IsCtx(1)) s = 5;
            else throw Der.Fail("TSTInfo: unexpected optional field");
            if (s <= stage) throw Der.Fail("TSTInfo: duplicated or out-of-order optional field");
            stage = s;
        }
        return t;
    }
}
