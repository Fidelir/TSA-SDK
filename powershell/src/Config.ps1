# SDK version, public defaults and internal limits (docs/sdk-contract.md).

class FidelirConfig {
    static [string] $Version = '1.0.0'
    static [string] $DefaultTsaUrl = 'https://trust.fidelir.com/tsa'
    static [string] $DefaultPolicyOid = '0.4.0.2023.1.1'
    static [string] $DefaultCaUrl = 'https://trust.fidelir.com/cer/root.cer'
    static [string] $DefaultOcspUrl = 'https://trust.fidelir.com/ocsp/root'
    static [string] $DefaultCrlUrl = 'https://trust.fidelir.com/crl/root.crl'
    # SHA-256 of the SubjectPublicKeyInfo DER of the Fidelir Trust Services Root CA.
    static [string] $DefaultRootSpkiPin = '5ca9772d54a693cb7cbe9f44339b9d133b38cb3897c3ba1217f4438460f10dfd'
    static [double] $DefaultTimeoutSec = 15

    hidden static [string] $UserAgent = 'fidelir-tsa-powershell/1.0'
    hidden static [double] $MaxTimeoutSec = 600
    hidden static [timespan] $ClockSkew = [timespan]::FromMinutes(5)
    hidden static [int] $MaxHttpBytes = 2 * 1024 * 1024
    hidden static [int] $MaxCrlHttpBytes = 10 * 1024 * 1024
    hidden static [int] $MaxAiaFetches = 4
    hidden static [int] $MaxChainIntermediates = 8
    hidden static [int] $MaxDerDepth = 32
    hidden static [int] $MinRsaBits = 2048
    hidden static [int] $MaxRsaBits = 8192
}

class Oid {
    static [string] $SignedData = '1.2.840.113549.1.7.2'
    static [string] $TstInfo = '1.2.840.113549.1.9.16.1.4'
    static [string] $ContentType = '1.2.840.113549.1.9.3'
    static [string] $MessageDigest = '1.2.840.113549.1.9.4'
    static [string] $SigningCertV2 = '1.2.840.113549.1.9.16.2.47'
    static [string] $Sha1 = '1.3.14.3.2.26'
    static [string] $Sha256 = '2.16.840.1.101.3.4.2.1'
    static [string] $Sha384 = '2.16.840.1.101.3.4.2.2'
    static [string] $Sha512 = '2.16.840.1.101.3.4.2.3'
    static [string] $RsaEncryption = '1.2.840.113549.1.1.1'
    static [string] $RsaSha256 = '1.2.840.113549.1.1.11'
    static [string] $RsaSha384 = '1.2.840.113549.1.1.12'
    static [string] $RsaSha512 = '1.2.840.113549.1.1.13'
    static [string] $EcPublicKey = '1.2.840.10045.2.1'
    static [string] $EcdsaSha256 = '1.2.840.10045.4.3.2'
    static [string] $EcdsaSha384 = '1.2.840.10045.4.3.3'
    static [string] $EcdsaSha512 = '1.2.840.10045.4.3.4'
    static [string] $P256 = '1.2.840.10045.3.1.7'
    static [string] $P384 = '1.3.132.0.34'
    static [string] $P521 = '1.3.132.0.35'
    static [string] $ExtSki = '2.5.29.14'
    static [string] $ExtKeyUsage = '2.5.29.15'
    static [string] $ExtBasicConstraints = '2.5.29.19'
    static [string] $ExtDeltaCrl = '2.5.29.27'
    static [string] $ExtIdp = '2.5.29.28'
    static [string] $ExtCdp = '2.5.29.31'
    static [string] $ExtEku = '2.5.29.37'
    static [string] $ExtAia = '1.3.6.1.5.5.7.1.1'
    static [string] $AdOcsp = '1.3.6.1.5.5.7.48.1'
    static [string] $AdCaIssuers = '1.3.6.1.5.5.7.48.2'
    static [string] $OcspBasic = '1.3.6.1.5.5.7.48.1.1'
    static [string] $OcspNoCheck = '1.3.6.1.5.5.7.48.1.5'
    static [string] $EkuTimeStamping = '1.3.6.1.5.5.7.3.8'
    static [string] $EkuOcspSigning = '1.3.6.1.5.5.7.3.9'
}
