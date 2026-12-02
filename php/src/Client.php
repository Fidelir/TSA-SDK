<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use Throwable;

/** @internal RFC 3161 timestamp request with full validation of the TSA response. */
final class Client
{
    private const SPEC = [
        'data' => 'string', 'stream' => 'stream', 'digest' => 'string', 'hashAlg' => 'string', 'tsaUrl' => 'string',
        'policyOid' => 'string', 'timeout' => 'number', 'transport' => 'callable',
    ];

    private static function reject(int $exit, string $category, string $step, string $msg, ?string $status = null): StampResult
    {
        $r = StampResult::fail($exit, $category, $step, $msg);
        $r->status = $status;
        return $r;
    }

    private static function rejectionMessage(string $status, TimeStampResp $r): string
    {
        $fail = $r->failInfo === [] ? 'none' : implode(',', $r->failInfo);
        $text = $r->statusText === [] ? 'none' : implode('; ', $r->statusText);
        return "TSA rejected request: status={$status}, failInfo={$fail}, statusString={$text}";
    }

    /** @param array<string,mixed> $o */
    public static function stamp(array $o): StampResult
    {
        $bad = Options::check($o, self::SPEC);
        if ($bad !== null) {
            return self::reject(1, 'usage', 'input', $bad);
        }
        if (Options::inputCount($o) !== 1) {
            return self::reject(1, 'usage', 'input', 'Specify exactly one of data, stream, or digest');
        }
        $alg = $o['hashAlg'] ?? 'sha256';
        $h = HashSpec::byName($alg);
        if ($h === null) {
            return self::reject(1, 'usage', 'input', "Unsupported hash algorithm: {$alg} (use sha256, sha384, or sha512)");
        }
        $digest = $o['digest'] ?? null;
        if ($digest !== null && strlen($digest) !== $h->size) {
            return self::reject(1, 'usage', 'input', 'Digest length ' . strlen($digest) . " does not match {$h->label} ({$h->size} bytes)");
        }
        $tsaUrl = $o['tsaUrl'] ?? Config::DEFAULT_TSA_URL;
        if (!Net::isHttpUrl($tsaUrl)) {
            return self::reject(1, 'usage', 'input', 'Invalid tsaUrl: unsupported URL scheme');
        }
        try {
            $timeout = Options::timeout($o['timeout'] ?? null);
        } catch (\InvalidArgumentException $e) {
            return self::reject(1, 'usage', 'input', $e->getMessage());
        }
        $policy = $o['policyOid'] ?? Config::DEFAULT_POLICY_OID;
        try {
            $policyDer = Der::encodeOid($policy);
        } catch (\InvalidArgumentException $e) {
            return self::reject(1, 'usage', 'input', "Invalid request parameters (policy OID '{$policy}'?): " . $e->getMessage());
        }

        try {
            $imprint = $h->hashInput($o['data'] ?? null, $o['stream'] ?? null, $digest);
        } catch (InputReadException $e) {
            return self::reject(1, 'io', 'input', $e->getMessage());
        }

        $rnd = random_bytes(8);
        $rnd[0] = chr((ord($rnd[0]) & 0x7f) | 0x40);
        $nonceHex = bin2hex($rnd);

        $req = Der::seq(
            "\x02\x01\x01",
            Der::seq(Der::seq(Der::encodeOid($h->oid), "\x05\x00"), Der::tlv(0x04, $imprint)),
            $policyDer,
            Der::uint($rnd),
            "\x01\x01\xff",
        );

        $net = new Net(false, false, $timeout, $o['transport'] ?? null);
        try {
            $respDer = $net->fetch('POST', $tsaUrl, Config::MAX_HTTP_BYTES, $req, 'application/timestamp-query');
        } catch (TransportException $e) {
            return self::reject(1, 'transport', 'http', 'TSA HTTP request failed: ' . $e->getMessage());
        }

        try {
            Der::assertStrict($respDer);
        } catch (VerificationException $e) {
            return self::reject(2, 'verification', 'response', 'Invalid TSA response: ' . $e->getMessage());
        }
        try {
            $resp = TimeStampResp::parse($respDer);
        } catch (VerificationException $e) {
            return self::reject(2, 'verification', 'response', 'Malformed TimeStampResp: ' . $e->getMessage());
        }
        $status = TimeStampResp::statusName($resp->status);
        if ($resp->status !== 0 && $resp->status !== 1) {
            return self::reject(2, 'verification', 'response', self::rejectionMessage($status, $resp), $status);
        }

        try {
            $pt = Verifier::parseToken($respDer);
            Verifier::verifyCmsSignature($pt, Verifier::findSigner($pt));
            $tst = $pt['tst'];
            if ($tst->nonce === null || !Der::intEq($tst->nonce, $rnd)) {
                throw Der::fail("Nonce mismatch: expected={$nonceHex} got=" . ($tst->nonce !== null ? Der::intHex($tst->nonce) : 'none'));
            }
            if ($tst->policy !== $policy) {
                throw Der::fail("Policy mismatch: expected={$policy} got={$tst->policy}");
            }
            if ($tst->imprintAlg !== $h->oid || !hash_equals($imprint, $tst->hashedMessage)) {
                throw Der::fail('messageImprint mismatch in TSA response');
            }
            return new StampResult(
                ok: true,
                exitCode: 0,
                status: $status,
                policy: $tst->policy,
                hashAlgorithm: $h->label,
                imprint: bin2hex($imprint),
                nonce: $nonceHex,
                serial: Der::intHex($tst->serial),
                genTime: Der::fmtMillis($tst->genTime),
                accuracy: TstInfo::formatAccuracy($tst->accuracy),
                tokenSize: strlen($pt['tokenDer']),
                tokenDer: $pt['tokenDer'],
            );
        } catch (VerificationException $e) {
            return self::reject(2, 'verification', 'response', 'Invalid TSA response: ' . $e->getMessage(), $status);
        } catch (Throwable $e) {
            return self::reject(2, 'verification', 'response', 'Invalid TSA response: Internal error: ' . get_class($e) . ': ' . $e->getMessage(), $status);
        }
    }
}
