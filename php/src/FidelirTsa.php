<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

require_once __DIR__ . '/Config.php';
require_once __DIR__ . '/Transport.php';
require_once __DIR__ . '/Asn1.php';
require_once __DIR__ . '/Cms.php';
require_once __DIR__ . '/X509.php';
require_once __DIR__ . '/Models/StampResult.php';
require_once __DIR__ . '/Models/VerifyResult.php';
require_once __DIR__ . '/Client.php';
require_once __DIR__ . '/Verifier.php';

/**
 * Stateless, in-memory SDK facade for Fidelir Public TSA (RFC 3161 stamp & local verification).
 *
 * Never touches the filesystem or environment, never prints, and never throws for usage, transport or
 * verification failures: every outcome is reported in the returned result.
 */
final class FidelirTsa
{
    public const VERSION = Config::VERSION;
    public const DEFAULT_TSA_URL = Config::DEFAULT_TSA_URL;
    public const DEFAULT_POLICY_OID = Config::DEFAULT_POLICY_OID;
    public const DEFAULT_CA_URL = Config::DEFAULT_CA_URL;
    public const DEFAULT_ROOT_SPKI_PIN = Config::DEFAULT_ROOT_SPKI_PIN;
    public const DEFAULT_OCSP_URL = Config::DEFAULT_OCSP_URL;
    public const DEFAULT_CRL_URL = Config::DEFAULT_CRL_URL;
    public const DEFAULT_TIMEOUT = Config::DEFAULT_TIMEOUT;

    /**
     * Requests a TimeStampToken; on success the DER token is in StampResult::$tokenDer.
     *
     * Options: exactly one of `data` (string), `stream` (readable stream resource, read to EOF, never closed) or
     * `digest` (binary string); `hashAlg` (sha256|sha384|sha512), `tsaUrl`, `policyOid`, `timeout` (seconds),
     * `transport` (callable, see Transport).
     *
     * @param array<string,mixed> $options
     */
    public static function stamp(array $options): StampResult
    {
        return Client::stamp($options);
    }

    /**
     * Verifies a TimeStampToken across all 7 mandatory checks.
     *
     * Options: `token` (DER TimeStampToken or TimeStampResp) and exactly one of `data` / `stream` / `digest`;
     * `nonce` (hex), `policyOid`, `ca` (DER/PEM trust anchor; default: fetch and SPKI-pin the Fidelir Root CA),
     * `ocspUrl`, `crlUrl`, `offlineCrl` (DER/PEM), `offline` (no network; requires `ca` and `offlineCrl`),
     * `allowHttp`, `allowPrivateNetwork`, `timeout` (seconds), `transport`.
     *
     * @param array<string,mixed> $options
     */
    public static function verify(array $options): VerifyResult
    {
        return Verifier::verify($options);
    }
}
