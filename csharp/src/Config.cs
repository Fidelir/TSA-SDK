namespace Fidelir.Tsa;

/// <summary>SDK version, public defaults and internal limits (docs/sdk-contract.md).</summary>
public static partial class FidelirTsa
{
    public const string Version = "1.0.0";
    public const string DefaultTsaUrl = "https://trust.fidelir.com/tsa";
    public const string DefaultPolicyOid = "0.4.0.2023.1.1";
    public const string DefaultCaUrl = "https://trust.fidelir.com/cer/root.cer";
    public const string DefaultOcspUrl = "https://trust.fidelir.com/ocsp/root";
    public const string DefaultCrlUrl = "https://trust.fidelir.com/crl/root.crl";
    /// <summary>SHA-256 of the SubjectPublicKeyInfo DER of the Fidelir Trust Services Root CA.</summary>
    public const string DefaultRootSpkiPin = "5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd";
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(15);

    internal const string UserAgent = "fidelir-tsa-csharp/1.0";
    internal static readonly TimeSpan MaxTimeout = TimeSpan.FromSeconds(600);
    internal static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);
    internal const int MaxHttpBytes = 2 * 1024 * 1024;
    internal const int MaxCrlHttpBytes = 10 * 1024 * 1024;
    internal const int MaxAiaFetches = 4;
    internal const int MaxChainIntermediates = 8;
    internal const int MaxDerDepth = 32;
    internal const int MinRsaBits = 2048;
    internal const int MaxRsaBits = 8192;
}

internal static class Oid
{
    public const string SignedData = "1.2.840.113549.1.7.2";
    public const string TstInfo = "1.2.840.113549.1.9.16.1.4";
    public const string ContentType = "1.2.840.113549.1.9.3";
    public const string MessageDigest = "1.2.840.113549.1.9.4";
    public const string SigningCertV2 = "1.2.840.113549.1.9.16.2.47";
    public const string Sha1 = "1.3.14.3.2.26";
    public const string Sha256 = "2.16.840.1.101.3.4.2.1";
    public const string Sha384 = "2.16.840.1.101.3.4.2.2";
    public const string Sha512 = "2.16.840.1.101.3.4.2.3";
    public const string RsaEncryption = "1.2.840.113549.1.1.1";
    public const string RsaSha256 = "1.2.840.113549.1.1.11";
    public const string RsaSha384 = "1.2.840.113549.1.1.12";
    public const string RsaSha512 = "1.2.840.113549.1.1.13";
    public const string EcPublicKey = "1.2.840.10045.2.1";
    public const string EcdsaSha256 = "1.2.840.10045.4.3.2";
    public const string EcdsaSha384 = "1.2.840.10045.4.3.3";
    public const string EcdsaSha512 = "1.2.840.10045.4.3.4";
    public const string P256 = "1.2.840.10045.3.1.7";
    public const string P384 = "1.3.132.0.34";
    public const string P521 = "1.3.132.0.35";
    public const string ExtSki = "2.5.29.14";
    public const string ExtKeyUsage = "2.5.29.15";
    public const string ExtBasicConstraints = "2.5.29.19";
    public const string ExtDeltaCrl = "2.5.29.27";
    public const string ExtIdp = "2.5.29.28";
    public const string ExtCdp = "2.5.29.31";
    public const string ExtEku = "2.5.29.37";
    public const string ExtAia = "1.3.6.1.5.5.7.1.1";
    public const string AdOcsp = "1.3.6.1.5.5.7.48.1";
    public const string AdCaIssuers = "1.3.6.1.5.5.7.48.2";
    public const string OcspBasic = "1.3.6.1.5.5.7.48.1.1";
    public const string OcspNoCheck = "1.3.6.1.5.5.7.48.1.5";
    public const string EkuTimeStamping = "1.3.6.1.5.5.7.3.8";
    public const string EkuOcspSigning = "1.3.6.1.5.5.7.3.9";
}
