using System.Numerics;
using System.Security.Cryptography;

namespace Fidelir.Tsa;

/// <summary>Stamp options. Exactly one of Data / Stream / Digest is required.</summary>
public sealed class StampOptions
{
    public byte[]? Data { get; init; }
    /// <summary>Read to EOF; never disposed by the SDK.</summary>
    public Stream? Stream { get; init; }
    /// <summary>Precomputed digest; its length must match HashAlg.</summary>
    public byte[]? Digest { get; init; }
    /// <summary>sha256 (default) | sha384 | sha512.</summary>
    public string? HashAlg { get; init; }
    public string? TsaUrl { get; init; }
    public string? PolicyOid { get; init; }
    /// <summary>Per HTTP request (default 15 s, max 600 s).</summary>
    public TimeSpan? Timeout { get; init; }
    public Transport? Transport { get; init; }
}

public static partial class FidelirTsa
{
    private static string RejectionMessage(string status, TimeStampResp r)
    {
        string fail = r.FailInfo.Count == 0 ? "none" : string.Join(",", r.FailInfo);
        string text = r.StatusText.Count == 0 ? "none" : string.Join("; ", r.StatusText);
        return $"TSA rejected request: status={status}, failInfo={fail}, statusString={text}";
    }

    /// <summary>
    /// Requests an RFC 3161 TimeStampToken; on success the DER token is in <see cref="StampResult.TokenDer"/>.
    /// Never touches the filesystem, never prints, and never throws for usage/transport/verification failures.
    /// </summary>
    public static async Task<StampResult> StampAsync(StampOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var o = options;
        static StampResult Fail(int exit, string category, string step, string msg, string? status = null)
        {
            var r = StampResult.Fail(exit, category, step, msg);
            r.Status = status;
            return r;
        }

        if (InputCount(o.Data, o.Stream, o.Digest) != 1) return Fail(1, "usage", "input", "Specify exactly one of data, stream, or digest");
        string alg = o.HashAlg ?? "sha256";
        var h = HashSpec.ByName(alg);
        if (h is null) return Fail(1, "usage", "input", $"Unsupported hash algorithm: {alg} (use sha256, sha384, or sha512)");
        if (o.Digest is not null && o.Digest.Length != h.Size)
            return Fail(1, "usage", "input", $"Digest length {o.Digest.Length} does not match {h.Label} ({h.Size} bytes)");
        string tsaUrl = o.TsaUrl ?? DefaultTsaUrl;
        if (!UrlUtil.IsHttpUrl(tsaUrl)) return Fail(1, "usage", "input", "Invalid tsaUrl: unsupported URL scheme");
        TimeSpan timeout;
        try { timeout = NormalizeTimeout(o.Timeout); } catch (ArgumentException e) { return Fail(1, "usage", "input", e.Message); }
        string policy = o.PolicyOid ?? DefaultPolicyOid;
        byte[] policyDer;
        try { policyDer = Der.EncodeOid(policy); }
        catch (FormatException e) { return Fail(1, "usage", "input", $"Invalid request parameters (policy OID '{policy}'?): {e.Message}"); }

        byte[] digest;
        try { digest = await h.HashInputAsync(o.Data, o.Stream, o.Digest, cancellationToken).ConfigureAwait(false); }
        catch (InputReadException e) { return Fail(1, "io", "input", e.Message); }

        byte[] rnd = RandomNumberGenerator.GetBytes(8);
        rnd[0] = (byte)((rnd[0] & 0x7f) | 0x40);
        var nonce = new BigInteger(rnd, isUnsigned: true, isBigEndian: true);
        string nonceHex = Convert.ToHexString(rnd).ToLowerInvariant();

        byte[] req = Der.Seq(
            new byte[] { 0x02, 0x01, 0x01 },
            Der.Seq(Der.Seq(Der.EncodeOid(h.OidValue), new byte[] { 0x05, 0x00 }), Der.Tlv(0x04, digest)),
            policyDer,
            Der.UInt(nonce),
            new byte[] { 0x01, 0x01, 0xff });

        var net = new Net { Timeout = timeout, Transport = o.Transport, Ct = cancellationToken };
        byte[] respDer;
        try { respDer = await net.FetchAsync("POST", tsaUrl, MaxHttpBytes, req, "application/timestamp-query").ConfigureAwait(false); }
        catch (TransportException e) { return Fail(1, "transport", "http", $"TSA HTTP request failed: {e.Message}"); }

        try { Der.AssertStrict(respDer); }
        catch (VerificationException e) { return Fail(2, "verification", "response", $"Invalid TSA response: {e.Message}"); }
        TimeStampResp resp;
        try { resp = TimeStampResp.Parse(respDer); }
        catch (VerificationException e) { return Fail(2, "verification", "response", $"Malformed TimeStampResp: {e.Message}"); }
        string status = TimeStampResp.StatusName(resp.Status);
        if (resp.Status is not (0 or 1)) return Fail(2, "verification", "response", RejectionMessage(status, resp), status);

        try
        {
            var pt = TokenChecks.ParseToken(respDer);
            TokenChecks.VerifyCmsSignature(pt, TokenChecks.FindSigner(pt));
            var tst = pt.Tst;
            if (tst.Nonce is null || tst.Nonce.Value != nonce)
                throw Der.Fail($"Nonce mismatch: expected={nonceHex} got={(tst.Nonce is { } n ? Der.IntHex(n) : "none")}");
            if (tst.Policy != policy) throw Der.Fail($"Policy mismatch: expected={policy} got={tst.Policy}");
            if (tst.ImprintAlg != h.OidValue || !TokenChecks.CtEq(tst.HashedMessage, digest))
                throw Der.Fail("messageImprint mismatch in TSA response");
            return new StampResult
            {
                Ok = true,
                ExitCode = 0,
                Status = status,
                Policy = tst.Policy,
                HashAlgorithm = h.Label,
                Imprint = Convert.ToHexString(digest).ToLowerInvariant(),
                Nonce = nonceHex,
                Serial = Der.IntHex(tst.Serial),
                GenTime = Der.FmtMillis(tst.GenTime),
                Accuracy = Accuracy.Format(tst.Accuracy),
                TokenSize = pt.TokenDer.Length,
                TokenDer = pt.TokenDer,
            };
        }
        catch (VerificationException e)
        {
            return Fail(2, "verification", "response", $"Invalid TSA response: {e.Message}", status);
        }
    }
}
