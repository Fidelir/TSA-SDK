using System.Globalization;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Fidelir.Tsa;

internal sealed class ParsedToken
{
    public required byte[] TokenDer { get; init; }
    public required byte[] TstDer { get; init; }
    public required SignerInfo Si { get; init; }
    public required TstInfo Tst { get; init; }
    public required List<Cert> Certs { get; init; }
}

internal static class TokenChecks
{
    public static bool CtEq(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);

    /// <summary>Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime.</summary>
    public static ParsedToken ParseToken(byte[] raw)
    {
        Der.AssertStrict(raw);
        var top = Der.ReadOne(raw, "Token");
        if (!top.IsUniv(Node.TSequence) || !top.Constructed) throw Der.Fail("Token is not a DER SEQUENCE");
        byte[] tokenDer = raw;
        var kids = top.Children("Token");
        if (kids.Count > 0 && kids[0].IsUniv(Node.TSequence))
        {
            var resp = TimeStampResp.Parse(raw);
            if (resp.Status is not (0 or 1))
                throw Der.Fail($"TimeStampResp status is not granted ({TimeStampResp.StatusName(resp.Status)})");
            tokenDer = resp.Token ?? throw Der.Fail("TimeStampResp contains no timeStampToken");
        }
        var sd = SignedData.Parse(tokenDer);
        if (sd.EContentType != Oid.TstInfo) throw Der.Fail($"encapContentInfo is not id-ct-TSTInfo ({sd.EContentType})");
        byte[] eContent = sd.EContent ?? throw Der.Fail("encapContentInfo has no eContent");
        Der.AssertStrict(eContent);
        var tst = TstInfo.Parse(eContent);
        if (tst.Version != 1) throw Der.Fail($"TSTInfo.version must be v1, got {tst.Version}");
        if (sd.SignerInfos.Count != 1) throw Der.Fail($"Expected 1 SignerInfo, got {sd.SignerInfos.Count}");
        var si = SignerInfo.Parse(sd.SignerInfos[0]);
        if (si.SignedAttrs is not null) Der.AssertStrict(si.SignedAttrs);
        var certs = new List<Cert>();
        foreach (var c in sd.Certificates)
        {
            try
            {
                certs.Add(Cert.Parse(c));
            }
            catch (VerificationException e)
            {
                throw Der.Fail($"Malformed embedded certificate: {e.Message}");
            }
        }
        return new ParsedToken { TokenDer = tokenDer, TstDer = eContent, Si = si, Tst = tst, Certs = certs };
    }

    public static Cert FindSigner(ParsedToken pt)
    {
        if (pt.Certs.Count == 0) throw Der.Fail("SignedData contains no embedded certificates");
        var si = pt.Si;
        if (si.SidSerial is { } serial)
            return pt.Certs.FirstOrDefault(c => c.Serial == serial && c.Issuer.AsSpan().SequenceEqual(si.SidIssuer))
                ?? throw Der.Fail($"TSU signer certificate (serial={Der.IntHex(serial)}) not found in token");
        return pt.Certs.FirstOrDefault(c => c.Ski is { Length: > 0 } k && CtEq(k, si.SidSki!))
            ?? throw Der.Fail("TSU signer certificate matching SKI not found in token");
    }

    private static void CheckSignerKey(PubKey key, string family)
    {
        if (key.Family == "rsa")
        {
            if (family != "rsa") throw Der.Fail("signatureAlgorithm requires an EC key but the signer key is not EC");
            if (key.RsaBits is < FidelirTsa.MinRsaBits or > FidelirTsa.MaxRsaBits)
                throw Der.Fail($"RSA key size {key.RsaBits} outside {FidelirTsa.MinRsaBits}-{FidelirTsa.MaxRsaBits}");
            return;
        }
        if (key.Family == "ec")
        {
            if (family != "ec") throw Der.Fail("signatureAlgorithm requires an RSA key but the signer key is not RSA");
            if (key.Curve is not (Oid.P256 or Oid.P384 or Oid.P521)) throw Der.Fail($"Unsupported EC curve {key.Curve}");
            return;
        }
        throw Der.Fail($"Unsupported signer public key type {key.Description}");
    }

    private static bool IssuerSerialMatches(List<Node> isr, Cert signer)
    {
        if (isr.Count != 2) return false;
        try
        {
            var gns = isr[0].Seq("IssuerSerial.issuer");
            if (gns.Count != 1 || !gns[0].IsCtx(4) || !gns[0].Constructed) return false;
            var name = gns[0].Explicit("directoryName");
            return name.Full.AsSpan().SequenceEqual(signer.Issuer) && Der.ToBig(isr[1].Int("IssuerSerial.serialNumber")) == signer.Serial;
        }
        catch (VerificationException)
        {
            return false;
        }
    }

    private static void VerifyEss(Node value, Cert signer, List<Cert> certs)
    {
        List<Node> scv2;
        try
        {
            scv2 = value.Seq("SigningCertificateV2");
        }
        catch (VerificationException)
        {
            throw Der.Fail("Malformed SigningCertificateV2");
        }
        if (scv2.Count == 0) throw Der.Fail("Malformed SigningCertificateV2");
        List<Node> entries;
        try
        {
            entries = scv2[0].Seq("SigningCertificateV2.certs");
        }
        catch (VerificationException e)
        {
            throw Der.Fail($"Malformed SigningCertificateV2: {e.Message}");
        }
        if (entries.Count == 0) throw Der.Fail("SigningCertificateV2 contains no ESSCertIDv2 entries");
        for (int idx = 0; idx < entries.Count; idx++)
        {
            List<Node> ess;
            try
            {
                ess = entries[idx].Seq("ESSCertIDv2");
            }
            catch (VerificationException)
            {
                throw Der.Fail("Malformed ESSCertIDv2 entry");
            }
            if (ess.Count == 0) throw Der.Fail("Malformed ESSCertIDv2 entry");
            int k = 0;
            var h = HashSpec.Sha256;
            if (ess[0].IsUniv(Node.TSequence))
            {
                string alg = ess[0].AlgOid("ESSCertIDv2.hashAlgorithm");
                h = HashSpec.ByOid(alg) ?? throw Der.Fail($"Disallowed ESSCertIDv2 hash algorithm OID: {alg}");
                k++;
            }
            if (k >= ess.Count) throw Der.Fail("Malformed ESSCertIDv2 entry");
            byte[] certHash = ess[k++].Octets("ESSCertIDv2.certHash");
            if (certHash.Length != h.Size) throw Der.Fail("ESSCertIDv2 certHash length does not match its hash algorithm");
            List<Node>? issuerSerial = null;
            if (k < ess.Count) issuerSerial = ess[k++].Seq("ESSCertIDv2.issuerSerial");
            if (k != ess.Count) throw Der.Fail("Malformed ESSCertIDv2 entry");
            if (idx == 0)
            {
                if (!CtEq(h.Digest(signer.Raw), certHash)) throw Der.Fail("ESSCertIDv2 certificate hash does not match TSU certificate");
                if (issuerSerial is not null && !IssuerSerialMatches(issuerSerial, signer))
                    throw Der.Fail("ESSCertIDv2 issuerSerial does not match TSU certificate");
                continue;
            }
            if (!certs.Any(c => CtEq(h.Digest(c.Raw), certHash)))
                throw Der.Fail("ESSCertIDv2 entry does not match any embedded certificate");
        }
    }

    public static void VerifyCmsSignature(ParsedToken pt, Cert signer)
    {
        var si = pt.Si;
        var h = HashSpec.ByOid(si.DigestAlg) ?? throw Der.Fail($"Disallowed CMS digest algorithm OID: {si.DigestAlg}");
        var alg = Sig.ByOid(si.SigAlg) ?? throw Der.Fail($"Disallowed CMS signature algorithm OID: {si.SigAlg}");
        if (alg.Hash is not null && alg.Hash != h) throw Der.Fail($"CMS digestAlgorithm ({h.Name}) mismatches signatureAlgorithm");
        CheckSignerKey(signer.Key, alg.Family);
        if (si.SignedAttrs is null || si.Attrs.Count == 0) throw Der.Fail("CMS SignerInfo missing required signedAttrs");
        Node Pick(string oid, string label)
        {
            var found = si.Attrs.Where(a => a.Type == oid).ToList();
            if (found.Count != 1 || found[0].Values.Count != 1)
                throw Der.Fail($"CMS signedAttrs must contain exactly one single-valued {label} attribute");
            return found[0].Values[0];
        }
        var ct = Pick(Oid.ContentType, "content-type");
        var md = Pick(Oid.MessageDigest, "message-digest");
        var scv2 = Pick(Oid.SigningCertV2, "SigningCertificateV2");
        string? ctOid = null;
        try { ctOid = ct.Oid("content-type"); } catch (VerificationException) { }
        if (ctOid != Oid.TstInfo) throw Der.Fail("Signed content-type attribute is not id-ct-TSTInfo");
        if (!CtEq(md.Octets("message-digest"), h.Digest(pt.TstDer))) throw Der.Fail("CMS message-digest does not match TSTInfo DER");
        VerifyEss(scv2, signer, pt.Certs);
        if (!Sig.VerifyRaw(signer.Key, alg.Family, h, si.SignedAttrs, si.Signature))
            throw Der.Fail("Cryptographic signature verification failed");
    }
}

/// <summary>Verification options. Token and exactly one of Data / Stream / Digest are required.</summary>
public sealed class VerifyOptions
{
    /// <summary>DER TimeStampToken or TimeStampResp.</summary>
    public byte[]? Token { get; init; }
    public byte[]? Data { get; init; }
    /// <summary>Read to EOF; never disposed by the SDK.</summary>
    public Stream? Stream { get; init; }
    public byte[]? Digest { get; init; }
    /// <summary>Expected nonce (hex); an empty string is a usage error.</summary>
    public string? Nonce { get; init; }
    public string? PolicyOid { get; init; }
    /// <summary>Trust anchor (DER/PEM). null = fetch and SPKI-pin the Fidelir Root CA.</summary>
    public byte[]? Ca { get; init; }
    public string? OcspUrl { get; init; }
    public string? CrlUrl { get; init; }
    /// <summary>Revocation from this CRL; AIA fetching disabled.</summary>
    public byte[]? OfflineCrl { get; init; }
    /// <summary>No network at all; requires Ca and OfflineCrl.</summary>
    public bool Offline { get; init; }
    public bool AllowHttp { get; init; }
    public bool AllowPrivateNetwork { get; init; }
    /// <summary>Per HTTP request (default 15 s, max 600 s).</summary>
    public TimeSpan? Timeout { get; init; }
    public Transport? Transport { get; init; }
}

public static partial class FidelirTsa
{
    private static readonly Regex NonceRe = new(@"^(0[xX])?[0-9a-fA-F]{1,256}\z", RegexOptions.CultureInvariant);
    private static readonly string[] CheckSteps = { "structure", "cmsSignature", "messageImprint", "policyAndNonce", "tsuProfile", "certChain", "revocation" };

    internal static TimeSpan NormalizeTimeout(TimeSpan? t)
    {
        if (t is null) return DefaultTimeout;
        if (t.Value <= TimeSpan.Zero || t.Value > MaxTimeout)
            throw new ArgumentException($"timeout must be positive and at most {MaxTimeout.TotalSeconds:0}s");
        return t.Value;
    }

    internal static int InputCount(object? a, object? b, object? c) => (a is null ? 0 : 1) + (b is null ? 0 : 1) + (c is null ? 0 : 1);

    // ── Step 5: TSU profile ─────────────────────────────────────────────────

    private static void CheckTsuProfile(Cert tsu, DateTime genTime)
    {
        if (tsu.IsCa) throw Der.Fail("TSU certificate has BasicConstraints CA=TRUE");
        if (tsu.HasKu(Cert.KuDigitalSignature) == false && tsu.HasKu(Cert.KuContentCommitment) == false)
            throw Der.Fail("TSU KeyUsage lacks digitalSignature/contentCommitment");
        var eku = tsu.GetExt(Oid.ExtEku) ?? throw Der.Fail("TSU certificate missing ExtendedKeyUsage");
        if (!eku.Critical) throw Der.Fail("TSU ExtendedKeyUsage is not marked critical");
        if (tsu.Eku is not { Count: 1 } || tsu.Eku[0] != Oid.EkuTimeStamping)
            throw Der.Fail("TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping");
        if (!tsu.ValidAt(genTime))
            throw Der.Fail($"genTime {Der.FmtMillis(genTime)} outside TSU validity [{Der.FmtSeconds(tsu.NotBefore)}, {Der.FmtSeconds(tsu.NotAfter)}]");
    }

    // ── Step 6: depth-first chain building with bounded AIA caIssuers fetching ──

    /// <summary>(Skip, validated addresses to pin) for a certificate-embedded URL; records a warning when blocked.</summary>
    private static async Task<(bool Skip, IReadOnlyList<IPAddress>? Addresses)> PolicySkipAsync(Net net, string kind, string url, List<string> warnings)
    {
        var (reason, addrs) = await net.PolicyCheckAsync(url).ConfigureAwait(false);
        if (reason is null) return (false, addrs);
        warnings.Add($"Skipped {kind} URL {url}: {reason}");
        return (true, null);
    }

    private sealed class ChainCtx
    {
        public required Cert Root { get; init; }
        public required long? RootPathLen { get; init; }
        public required DateTime GenTime { get; init; }
        public required bool AllowAia { get; init; }
        public required Net Net { get; init; }
        public required List<string> Warnings { get; init; }
        public List<Cert> Pool { get; } = new();
        public HashSet<string> Known { get; } = new();
        public HashSet<string> Fetched { get; } = new();
        public int Budget { get; set; } = MaxAiaFetches;
        public string? TransportError { get; set; }

        public async Task<bool> FetchAiaAsync(Cert cur)
        {
            bool added = false;
            foreach (string url in cur.AiaCaIssuers)
            {
                if (!Fetched.Add(url)) continue;
                byte[] raw;
                try
                {
                    var (skip, addrs) = await PolicySkipAsync(Net, "AIA caIssuers", url, Warnings).ConfigureAwait(false);
                    if (skip) continue;
                    if (Budget <= 0) break;
                    Budget--;
                    raw = await Net.FetchAsync("GET", url, MaxHttpBytes, pinnedAddresses: addrs).ConfigureAwait(false);
                }
                catch (TransportException e)
                {
                    TransportError = e.Message;
                    continue;
                }
                List<Cert> bundle;
                try
                {
                    bundle = Cert.ParseBundle(raw);
                }
                catch (Exception e) when (e is VerificationException or FormatException)
                {
                    Warnings.Add($"Ignored unusable AIA caIssuers response ({url}): {e.Message}");
                    continue;
                }
                bool fresh = false;
                foreach (var c in bundle)
                {
                    if (Known.Add(Convert.ToHexString(c.Raw)))
                    {
                        Pool.Add(c);
                        fresh = true;
                    }
                }
                if (fresh)
                {
                    Warnings.Add($"Fetched missing intermediate CA via AIA caIssuers ({url})");
                    added = true;
                }
            }
            return added;
        }

        private bool Acceptable(Cert child, Cert cand, int caBelow)
        {
            if (!child.IssuedBy(cand)) return false;
            if (cand.BasicConstraints is not { Ca: true } bc || (bc.PathLen is { } p && caBelow > p)) return false;
            if (cand.HasKu(Cert.KuKeyCertSign) == false) return false;
            return cand.ValidAt(GenTime);
        }

        public async Task<List<Cert>?> DfsAsync(Cert cur, List<Cert> chain)
        {
            int intermediates = chain.Count - 1;
            if (cur.IssuedBy(Root) && (RootPathLen is null || intermediates <= RootPathLen)) return chain.Append(Root).ToList();
            if (intermediates >= MaxChainIntermediates) return null;
            var tried = new HashSet<Cert>(ReferenceEqualityComparer.Instance);
            while (true)
            {
                foreach (var cand in Pool.ToList())
                {
                    if (tried.Contains(cand) || chain.Contains(cand) || !cand.Subject.AsSpan().SequenceEqual(cur.Issuer)) continue;
                    tried.Add(cand);
                    if (!Acceptable(cur, cand, intermediates)) continue;
                    var found = await DfsAsync(cand, chain.Append(cand).ToList()).ConfigureAwait(false);
                    if (found is not null) return found;
                }
                if (!AllowAia || !await FetchAiaAsync(cur).ConfigureAwait(false)) return null;
            }
        }
    }

    private static async Task<(Cert Issuer, int Length)> VerifyChainAsync(
        Cert tsu, List<Cert> embedded, Cert root, DateTime genTime, bool allowAia, Net net, List<string> warnings)
    {
        if (root.BasicConstraints is not { } rbc) throw Der.Fail("Trust anchor missing BasicConstraints");
        if (!rbc.Ca) throw Der.Fail("Trust anchor BasicConstraints CA is FALSE");
        if (root.HasKu(Cert.KuKeyCertSign) == false) throw Der.Fail("Trust anchor KeyUsage missing keyCertSign");
        if (!root.ValidAt(genTime)) throw Der.Fail("genTime outside Root CA validity window");
        if (!root.IssuedBy(root)) throw Der.Fail("Root CA self-signature invalid");
        var ctx = new ChainCtx { Root = root, RootPathLen = rbc.PathLen, GenTime = genTime, AllowAia = allowAia, Net = net, Warnings = warnings };
        ctx.Known.Add(Convert.ToHexString(tsu.Raw));
        ctx.Known.Add(Convert.ToHexString(root.Raw));
        foreach (var c in embedded)
            if (ctx.Known.Add(Convert.ToHexString(c.Raw))) ctx.Pool.Add(c);
        var chain = await ctx.DfsAsync(tsu, new List<Cert> { tsu }).ConfigureAwait(false);
        if (chain is null)
        {
            if (ctx.TransportError is not null)
                throw new TransportException($"Cannot build X.509 chain: AIA caIssuers fetch failed: {ctx.TransportError}");
            throw Der.Fail("Cannot build verified X.509 chain from TSU certificate to trust anchor");
        }
        return (chain[1], chain.Count);
    }

    // ── Step 7a: OCSP (RFC 6960) ────────────────────────────────────────────

    private static string OcspStatusName(long s) => s switch
    {
        1 => "MALFORMED_REQUEST",
        2 => "INTERNAL_ERROR",
        3 => "TRY_LATER",
        5 => "SIG_REQUIRED",
        6 => "UNAUTHORIZED",
        _ => $"status({s})",
    };

    private static bool MatchesResponderId(Cert c, Node rid)
    {
        if (rid.Class != Node.Context) return false;
        try
        {
            var inner = rid.Explicit("ResponderID");
            return rid.Tag switch
            {
                1 => inner.Full.AsSpan().SequenceEqual(c.Subject),
                2 => TokenChecks.CtEq(SHA1.HashData(c.SpkiBits), inner.Octets("KeyHash")),
                _ => false,
            };
        }
        catch (VerificationException)
        {
            return false;
        }
    }

    private static Cert ResolveOcspSigner(Node rid, List<Node> embedded, Cert issuer, DateTime now)
    {
        if (MatchesResponderId(issuer, rid)) return issuer;
        foreach (var raw in embedded)
        {
            Cert cand;
            try { cand = Cert.Parse(raw.Full); } catch (VerificationException) { continue; }
            if (!MatchesResponderId(cand, rid)) continue;
            if (!cand.IssuedBy(issuer)) throw Der.Fail("OCSP responder certificate is not issued by the TSU issuer");
            if (!cand.ValidAt(now)) throw Der.Fail("OCSP responder certificate expired or not yet valid");
            if (cand.HasKu(Cert.KuDigitalSignature) == false) throw Der.Fail("OCSP responder certificate missing digitalSignature KeyUsage");
            if (cand.Eku is null) throw Der.Fail("OCSP responder certificate missing ExtendedKeyUsage");
            if (!cand.Eku.Contains(Oid.EkuOcspSigning)) throw Der.Fail("OCSP responder certificate missing id-kp-OCSPSigning EKU");
            if (cand.GetExt(Oid.OcspNoCheck) is null) throw Der.Fail("OCSP responder certificate missing id-pkix-ocsp-nocheck extension");
            return cand;
        }
        throw Der.Fail("No valid OCSP responder certificate matching ResponderID");
    }

    private static async Task<RevocationInfo> CheckOcspAsync(Cert tsu, Cert issuer, string url, Net net, IReadOnlyList<IPAddress>? pinnedAddresses = null)
    {
        byte[] nameHash = SHA1.HashData(issuer.Subject);
        byte[] keyHash = SHA1.HashData(issuer.SpkiBits);
        byte[] certId = Der.Seq(Der.Seq(Der.EncodeOid(Oid.Sha1), new byte[] { 0x05, 0x00 }),
            Der.Tlv(0x04, nameHash), Der.Tlv(0x04, keyHash), Der.UInt(tsu.Serial));
        byte[] req = Der.Seq(Der.Seq(Der.Seq(Der.Seq(certId))));
        byte[] body = await net.FetchAsync("POST", url, MaxHttpBytes, req, "application/ocsp-request", pinnedAddresses).ConfigureAwait(false);

        List<Node> resp;
        try
        {
            resp = Der.ReadOne(body, "OCSPResponse").Seq("OCSPResponse");
        }
        catch (VerificationException e)
        {
            throw Der.Fail($"Malformed OCSPResponse DER: {e.Message}");
        }
        if (resp.Count == 0 || !resp[0].IsUniv(Node.TEnumerated)) throw Der.Fail("Malformed OCSPResponse DER: missing responseStatus");
        long status = resp[0].Body.Length == 1 ? resp[0].Body[0] : -1;
        if (status != 0) throw Der.Fail($"OCSP responder returned non-successful status: {OcspStatusName(status)}");
        if (resp.Count < 2 || !resp[1].IsCtx(0)) throw Der.Fail("Malformed OCSPResponse DER: missing responseBytes");
        var rb = resp[1].Explicit("responseBytes").Seq("ResponseBytes");
        if (rb.Count != 2) throw Der.Fail("Malformed OCSPResponse DER: malformed responseBytes");
        string rtype = rb[0].Oid("responseType");
        if (rtype != Oid.OcspBasic) throw Der.Fail($"Unsupported OCSP responseType {rtype}");
        List<Node> basic;
        try
        {
            basic = Der.ReadOne(rb[1].Octets("response"), "BasicOCSPResponse").Seq("BasicOCSPResponse");
        }
        catch (VerificationException e)
        {
            throw Der.Fail($"Malformed BasicOCSPResponse: {e.Message}");
        }
        if (basic.Count < 3) throw Der.Fail("Malformed BasicOCSPResponse: missing fields");
        var tbs = basic[0];
        string sigAlg = basic[1].AlgOid("BasicOCSPResponse.signatureAlgorithm");
        byte[] sig = basic[2].Bits("BasicOCSPResponse.signature");
        var certs = basic.Count > 3 && basic[3].IsCtx(0) ? basic[3].Explicit("certs").Seq("certs") : new List<Node>();
        List<Node> rd;
        try
        {
            rd = tbs.Seq("ResponseData");
        }
        catch (VerificationException e)
        {
            throw Der.Fail($"Malformed OCSP ResponseData: {e.Message}");
        }
        int i = rd.Count > 0 && rd[0].IsCtx(0) ? 1 : 0;
        if (rd.Count < i + 3) throw Der.Fail("Malformed OCSP ResponseData: missing fields");
        var rid = rd[i];
        Der.ParseTime(rd[i + 1], "producedAt");
        var responses = rd[i + 2].Seq("responses");

        var now = DateTime.UtcNow;
        var signer = ResolveOcspSigner(rid, certs, issuer, now);
        if (Sig.Bound(sigAlg) is not { } a) throw Der.Fail($"Disallowed OCSP signature hash algorithm: {sigAlg}");
        if (!Sig.VerifyRaw(signer.Key, a.Family, a.Hash, tbs.Full, sig)) throw Der.Fail("Cryptographic signature verification failed");
        if (responses.Count != 1) throw Der.Fail($"OCSP response must contain exactly one SingleResponse, got {responses.Count}");
        var sr = responses[0].Seq("SingleResponse");
        if (sr.Count < 3) throw Der.Fail("Malformed SingleResponse");
        var cid = sr[0].Seq("CertID");
        bool cidOk;
        try
        {
            cidOk = cid.Count == 4 && cid[0].AlgOid("CertID.hashAlgorithm") == Oid.Sha1
                && TokenChecks.CtEq(cid[1].Octets("issuerNameHash"), nameHash)
                && TokenChecks.CtEq(cid[2].Octets("issuerKeyHash"), keyHash)
                && Der.ToBig(cid[3].Int("serialNumber")) == tsu.Serial;
        }
        catch (VerificationException)
        {
            cidOk = false;
        }
        if (!cidOk) throw Der.Fail("OCSP response CertID does not match TSU certificate and issuer");
        var certStatus = sr[1];
        var thisUpdate = Der.ParseTime(sr[2], "thisUpdate");
        DateTime? nextUpdate = null;
        foreach (var n in sr.Skip(3))
            if (n.IsCtx(0)) nextUpdate = Der.ParseTime(n.Explicit("nextUpdate"), "nextUpdate");
        if (thisUpdate > now + ClockSkew) throw Der.Fail("OCSP thisUpdate missing or in the future");
        if (nextUpdate is null) throw Der.Fail("OCSP response missing mandatory nextUpdate");
        if (now - ClockSkew > nextUpdate) throw Der.Fail($"OCSP response expired at {Der.FmtSeconds(nextUpdate.Value)}");
        if (certStatus.Class != Node.Context || certStatus.Tag > 2) throw Der.Fail("Unrecognized OCSP certStatus");
        if (certStatus.Tag == 1)
        {
            string at = "";
            try { at = Der.FmtSeconds(Der.ParseTime(certStatus.Children("RevokedInfo")[0], "revocationTime")); }
            catch (Exception e) when (e is VerificationException or ArgumentOutOfRangeException) { }
            throw Der.Fail($"TSU certificate is REVOKED via OCSP (at {at})");
        }
        if (certStatus.Tag == 2) throw Der.Fail("OCSP responder returned UNKNOWN status for TSU certificate");
        return new RevocationInfo
        {
            Method = "ocsp", Status = "good", Source = url,
            ThisUpdate = Der.FmtSeconds(thisUpdate), NextUpdate = Der.FmtSeconds(nextUpdate.Value), FallbackUsed = false,
        };
    }

    // ── Step 7b: CRL ────────────────────────────────────────────────────────

    private static void CheckIdp(byte[] value)
    {
        foreach (var f in Der.ReadOne(value, "IssuingDistributionPoint").Seq("IssuingDistributionPoint"))
        {
            bool restricts = f.Tag switch
            {
                0 => true,
                1 => false,
                2 or 4 or 5 => f.Body.Length > 0 && f.Body[0] != 0,
                3 => f.Body.Length > 1 && f.Body.Skip(1).Any(b => b != 0),
                _ => true,
            };
            if (f.Class != Node.Context || restricts)
                throw Der.Fail("CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)");
        }
    }

    private static RevocationInfo CheckCrl(Cert tsu, Cert issuer, byte[] raw, string source, bool fallback)
    {
        VerificationException Malformed(string e) => Der.Fail($"Malformed CRL ({source}): {e}");
        byte[] der = raw;
        string sigAlg;
        byte[] sig, issuerDer;
        Node tbsNode;
        DateTime thisUpdate;
        DateTime? nextUpdate = null;
        var revoked = new List<(BigInteger Serial, DateTime At)>();
        var exts = new List<(string Oid, byte[] Value)>();
        try
        {
            if (Der.Contains(raw, "-----BEGIN X509 CRL-----"))
            {
                var blocks = Der.PemBlocks(raw, "X509 CRL");
                if (blocks.Count == 0) throw Malformed("no PEM block");
                der = blocks[0];
            }
            var top = Der.ReadOne(der, "CertificateList").Seq("CertificateList");
            if (top.Count != 3) throw Der.Fail("unexpected number of fields");
            tbsNode = top[0];
            sigAlg = top[1].AlgOid("CertificateList.signatureAlgorithm");
            sig = top[2].Bits("CertificateList.signature");
            var tbs = tbsNode.Seq("TBSCertList");
            int i = tbs.Count > 0 && tbs[0].IsUniv(Node.TInteger) ? 1 : 0;
            if (tbs.Count < i + 3) throw Der.Fail("TBSCertList: missing fields");
            tbs[i].AlgOid("TBSCertList.signature");
            tbs[i + 1].Seq("TBSCertList.issuer");
            issuerDer = tbs[i + 1].Full;
            thisUpdate = Der.ParseTime(tbs[i + 2], "thisUpdate");
            foreach (var n in tbs.Skip(i + 3))
            {
                if (n.IsUniv(Node.TUtcTime) || n.IsUniv(Node.TGeneralizedTime))
                {
                    nextUpdate = Der.ParseTime(n, "nextUpdate");
                }
                else if (n.IsUniv(Node.TSequence))
                {
                    foreach (var rc in n.Children("revokedCertificates"))
                    {
                        var k = rc.Seq("RevokedCertificate");
                        if (k.Count < 2) throw Der.Fail("RevokedCertificate: malformed");
                        revoked.Add((Der.ToBig(k[0].Int("userCertificate")), Der.ParseTime(k[1], "revocationDate")));
                    }
                }
                else if (n.IsCtx(0))
                {
                    foreach (var e in n.Explicit("crlExtensions").Seq("Extensions"))
                    {
                        var f = e.Seq("Extension");
                        if (f.Count < 2) throw Der.Fail("Extension: malformed");
                        exts.Add((f[0].Oid("Extension.extnID"), f[^1].Octets("extnValue")));
                    }
                }
                else
                {
                    throw Der.Fail("TBSCertList: unexpected field");
                }
            }
        }
        catch (Exception e) when (e is VerificationException or FormatException)
        {
            if (e.Message.StartsWith("Malformed CRL", StringComparison.Ordinal)) throw;
            throw Malformed(e.Message);
        }

        if (!issuerDer.AsSpan().SequenceEqual(issuer.Subject)) throw Der.Fail("CRL issuer does not match TSU issuer subject");
        if (issuer.HasKu(Cert.KuCrlSign) == false) throw Der.Fail("TSU issuer certificate missing cRLSign KeyUsage");
        if (Sig.Bound(sigAlg) is not { } a) throw Der.Fail($"Disallowed CRL signature hash algorithm: {sigAlg}");
        if (!Sig.VerifyRaw(issuer.Key, a.Family, a.Hash, tbsNode.Full, sig)) throw Der.Fail("CRL signature is NOT valid under issuer CA");
        if (exts.Any(e => e.Oid == Oid.ExtDeltaCrl)) throw Der.Fail("Delta CRL is not accepted as a full revocation list");
        foreach (var e in exts.Where(e => e.Oid == Oid.ExtIdp)) CheckIdp(e.Value);
        var now = DateTime.UtcNow;
        if (thisUpdate > now + ClockSkew) throw Der.Fail("CRL thisUpdate is in the future");
        if (nextUpdate is null) throw Der.Fail("CRL missing mandatory nextUpdate");
        if (now - ClockSkew > nextUpdate) throw Der.Fail($"CRL expired at {Der.FmtSeconds(nextUpdate.Value)}");
        foreach (var (serial, at) in revoked)
            if (serial == tsu.Serial) throw Der.Fail($"TSU certificate is REVOKED in CRL (at {Der.FmtSeconds(at)})");
        return new RevocationInfo
        {
            Method = "crl", Status = "good", Source = source,
            ThisUpdate = Der.FmtSeconds(thisUpdate), NextUpdate = Der.FmtSeconds(nextUpdate.Value), FallbackUsed = fallback,
        };
    }

    /// <summary>override → first certificate-embedded URL (subject to network policy) → default.
    /// Returns the URL and the validated addresses to pin (null for trusted-configuration URLs).</summary>
    private static async Task<(string Url, IReadOnlyList<IPAddress>? Addresses)> SelectUrlAsync(Net net, string? over, List<string> embedded, string kind, string def, List<string> warnings)
    {
        if (!string.IsNullOrEmpty(over)) return (over, null);
        if (embedded.Count > 0)
        {
            var (skip, addrs) = await PolicySkipAsync(net, kind, embedded[0], warnings).ConfigureAwait(false);
            if (!skip) return (embedded[0], addrs);
        }
        return (def, null);
    }

    // ── VERIFY (public API) ─────────────────────────────────────────────────

    /// <summary>
    /// Verifies an RFC 3161 TimeStampToken entirely in memory across all 7 mandatory checks.
    /// Never touches the filesystem, never prints, and never throws for usage/transport/verification failures.
    /// </summary>
    public static async Task<VerifyResult> VerifyAsync(VerifyOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var res = new VerifyResult { Valid = false, ExitCode = 2 };
        VerifyResult Fail(int exit, string category, string step, string msg)
        {
            res.Valid = false;
            res.ExitCode = exit;
            if (CheckSteps.Contains(step)) res.Checks[step] = new CheckResult { Passed = false, Detail = msg };
            res.Error = new ErrorInfo { Category = category, Step = step, Message = msg };
            return res;
        }

        var o = options;
        if (o.Token is null) return Fail(1, "usage", "input", "token is required");
        if (InputCount(o.Data, o.Stream, o.Digest) != 1) return Fail(1, "usage", "input", "Specify exactly one of data, stream, or digest");
        BigInteger? expectedNonce = null;
        if (o.Nonce is not null)
        {
            if (!NonceRe.IsMatch(o.Nonce)) return Fail(1, "usage", "input", $"Invalid nonce hex: '{o.Nonce}'");
            string h = o.Nonce.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? o.Nonce[2..] : o.Nonce;
            expectedNonce = BigInteger.Parse("0" + h, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
        }
        foreach (var (label, url) in new[] { ("ocspUrl", o.OcspUrl), ("crlUrl", o.CrlUrl) })
            if (url is not null && !UrlUtil.IsHttpUrl(url)) return Fail(1, "usage", "input", $"Invalid {label}: unsupported URL scheme");
        if (o.Offline && (o.Ca is null || o.OfflineCrl is null)) return Fail(1, "usage", "input", "Offline mode requires ca and offlineCrl");
        TimeSpan timeout;
        try { timeout = NormalizeTimeout(o.Timeout); } catch (ArgumentException e) { return Fail(1, "usage", "input", e.Message); }
        string policy = o.PolicyOid ?? DefaultPolicyOid;
        var net = new Net { AllowHttp = o.AllowHttp, AllowPrivateNetwork = o.AllowPrivateNetwork, Timeout = timeout, Transport = o.Transport, Ct = cancellationToken };

        Cert root;
        if (o.Ca is not null)
        {
            try { root = Cert.ParseAuto(o.Ca); }
            catch (Exception e) when (e is VerificationException or FormatException)
            {
                return Fail(1, "usage", "trustAnchor", $"Cannot parse Root CA certificate: {e.Message}");
            }
        }
        else
        {
            byte[] raw;
            try { raw = await net.FetchAsync("GET", DefaultCaUrl, MaxHttpBytes).ConfigureAwait(false); }
            catch (TransportException e) { return Fail(1, "transport", "trustAnchor", $"Cannot fetch Root CA: {e.Message}"); }
            try { root = Cert.ParseAuto(raw); }
            catch (Exception e) when (e is VerificationException or FormatException)
            {
                return Fail(2, "verification", "trustAnchor", $"Cannot parse fetched Root CA certificate: {e.Message}");
            }
            string got = Convert.ToHexString(SHA256.HashData(root.Spki)).ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(got), System.Text.Encoding.ASCII.GetBytes(DefaultRootSpkiPin)))
                return Fail(2, "verification", "trustAnchor", $"Auto-fetched Root CA SPKI pin mismatch: got={got} expected={DefaultRootSpkiPin}");
        }

        string step = "structure";
        try
        {
            var pt = TokenChecks.ParseToken(o.Token);
            var tst = pt.Tst;
            res.Serial = Der.IntHex(tst.Serial);
            res.GenTime = Der.FmtMillis(tst.GenTime);
            res.Checks["structure"] = new CheckResult { Passed = true, Detail = "valid CMS SignedData / TSTInfo" };

            step = "cmsSignature";
            var signer = TokenChecks.FindSigner(pt);
            TokenChecks.VerifyCmsSignature(pt, signer);
            res.Checks["cmsSignature"] = new CheckResult { Passed = true, Detail = "CMS signature & ESSCertIDv2 valid" };

            step = "messageImprint";
            var h = HashSpec.ByOid(tst.ImprintAlg) ?? throw Der.Fail($"Unsupported messageImprint hash OID: {tst.ImprintAlg}");
            res.HashAlgorithm = h.Label;
            res.Imprint = Convert.ToHexString(tst.HashedMessage).ToLowerInvariant();
            byte[] expected;
            try { expected = await h.HashInputAsync(o.Data, o.Stream, o.Digest, cancellationToken).ConfigureAwait(false); }
            catch (InputReadException e) { return Fail(1, "io", "messageImprint", e.Message); }
            string expectedHex = Convert.ToHexString(expected).ToLowerInvariant();
            if (!TokenChecks.CtEq(tst.HashedMessage, expected))
                throw Der.Fail($"messageImprint mismatch: token={res.Imprint} input={expectedHex}");
            res.Checks["messageImprint"] = new CheckResult { Passed = true, Detail = $"{h.Label} matches ({expectedHex[..16]}...)" };

            step = "policyAndNonce";
            res.Policy = tst.Policy;
            res.Nonce = tst.Nonce is { } tn ? Der.IntHex(tn) : null;
            if (tst.Policy != policy) throw Der.Fail($"Policy OID mismatch: token={tst.Policy} expected={policy}");
            string nonceNote;
            if (expectedNonce is { } exp)
            {
                if (tst.Nonce is null || tst.Nonce.Value != exp)
                    throw Der.Fail($"Nonce mismatch: expected={Der.MagHex(exp)} token={(tst.Nonce is { } n ? Der.IntHex(n) : "none")}");
                nonceNote = $"nonce={Der.MagHex(exp).PadLeft(16, '0')}";
            }
            else
            {
                nonceNote = tst.Nonce is not null ? "nonce=present (unchecked)" : "nonce=none (unchecked)";
            }
            res.Checks["policyAndNonce"] = new CheckResult { Passed = true, Detail = $"policy={tst.Policy}, {nonceNote}" };

            step = "tsuProfile";
            CheckTsuProfile(signer, tst.GenTime);
            res.Checks["tsuProfile"] = new CheckResult { Passed = true, Detail = $"CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at {res.GenTime}" };

            step = "certChain";
            var (issuer, chainLen) = await VerifyChainAsync(signer, pt.Certs, root, tst.GenTime, o.OfflineCrl is null && !o.Offline, net, res.Warnings).ConfigureAwait(false);
            string rootSubject = Der.Rfc4514(root.Subject);
            res.ChainLength = chainLen;
            res.RootSubject = rootSubject;
            res.Checks["certChain"] = new CheckResult { Passed = true, Detail = $"{chainLen}-cert chain verified against {rootSubject}" };

            step = "revocation";
            RevocationInfo rev;
            if (o.OfflineCrl is not null)
            {
                rev = CheckCrl(signer, issuer, o.OfflineCrl, "offline-memory", false);
            }
            else
            {
                var (target, targetAddrs) = await SelectUrlAsync(net, o.OcspUrl, signer.AiaOcsp, "AIA OCSP", DefaultOcspUrl, res.Warnings).ConfigureAwait(false);
                try
                {
                    rev = await CheckOcspAsync(signer, issuer, target, net, targetAddrs).ConfigureAwait(false);
                }
                catch (TransportException te)
                {
                    var (crlTarget, crlAddrs) = await SelectUrlAsync(net, o.CrlUrl, signer.CrlDps, "CRL distribution point", DefaultCrlUrl, res.Warnings).ConfigureAwait(false);
                    res.Warnings.Add($"OCSP transport unavailable ({te.Message}); fell back to CRL {crlTarget}");
                    byte[] crl = await net.FetchAsync("GET", crlTarget, MaxCrlHttpBytes, pinnedAddresses: crlAddrs).ConfigureAwait(false);
                    rev = CheckCrl(signer, issuer, crl, crlTarget, true);
                }
            }
            res.Revocation = rev;
            string detail = rev.Method == "ocsp"
                ? $"OCSP good (thisUpdate={rev.ThisUpdate}, nextUpdate={rev.NextUpdate})"
                : $"CRL good ({rev.Source}, nextUpdate={rev.NextUpdate})";
            res.Checks["revocation"] = new CheckResult { Passed = true, Detail = detail };
            res.Valid = true;
            res.ExitCode = 0;
            res.Error = null;
            return res;
        }
        catch (TransportException e)
        {
            return Fail(1, "transport", step, e.Message);
        }
        catch (VerificationException e)
        {
            return Fail(2, "verification", step, e.Message);
        }
    }
}
