<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use DateTimeImmutable;
use Throwable;

/** @internal Option-array validation shared by stamp and verify. */
final class Options
{
    /**
     * @param array<string,mixed> $o
     * @param array<string,string> $spec key => string|stream|bool|number|callable
     */
    public static function check(array $o, array $spec): ?string
    {
        foreach ($o as $k => $v) {
            if (!is_string($k) || !isset($spec[$k])) {
                return "Unknown option: {$k}";
            }
            if ($v === null) {
                continue;
            }
            $ok = match ($spec[$k]) {
                'string' => is_string($v),
                'stream' => is_resource($v) && get_resource_type($v) === 'stream',
                'bool' => is_bool($v),
                'number' => (is_int($v) || is_float($v)) && is_finite((float) $v),
                'callable' => is_callable($v),
                default => false,
            };
            if (!$ok) {
                return "Option {$k} must be a {$spec[$k]}";
            }
        }
        return null;
    }

    public static function inputCount(array $o): int
    {
        return (int) (($o['data'] ?? null) !== null) + (int) (($o['stream'] ?? null) !== null) + (int) (($o['digest'] ?? null) !== null);
    }

    public static function timeout(mixed $t): float
    {
        if ($t === null) {
            return (float) Config::DEFAULT_TIMEOUT;
        }
        if ($t <= 0 || $t > Config::MAX_TIMEOUT) {
            throw new \InvalidArgumentException('timeout must be positive and at most ' . Config::MAX_TIMEOUT . 's');
        }
        return (float) $t;
    }
}

/** @internal Local RFC 3161 verification: 7 mandatory checks, entirely in memory. */
final class Verifier
{
    private const NONCE_RE = '/^(0[xX])?[0-9a-fA-F]{1,256}$/D';
    private const CHECK_STEPS = ['structure', 'cmsSignature', 'messageImprint', 'policyAndNonce', 'tsuProfile', 'certChain', 'revocation'];
    private const SPEC = [
        'token' => 'string', 'data' => 'string', 'stream' => 'stream', 'digest' => 'string', 'nonce' => 'string',
        'policyOid' => 'string', 'ca' => 'string', 'ocspUrl' => 'string', 'crlUrl' => 'string', 'offlineCrl' => 'string',
        'offline' => 'bool', 'allowHttp' => 'bool', 'allowPrivateNetwork' => 'bool', 'timeout' => 'number', 'transport' => 'callable',
    ];

    // ── Steps 1–2: structure and CMS signature (shared with stamp) ──────────

    /** Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime. @return array{tokenDer:string, tstDer:string, si:SignerInfo, tst:TstInfo, certs:list<Cert>} */
    public static function parseToken(string $raw): array
    {
        Der::assertStrict($raw);
        $top = Der::readOne($raw, 'Token');
        if (!$top->isUniv(Node::SEQUENCE) || !$top->constructed) {
            throw Der::fail('Token is not a DER SEQUENCE');
        }
        $tokenDer = $raw;
        $kids = $top->children('Token');
        if ($kids !== [] && $kids[0]->isUniv(Node::SEQUENCE)) {
            $resp = TimeStampResp::parse($raw);
            if ($resp->status !== 0 && $resp->status !== 1) {
                throw Der::fail('TimeStampResp status is not granted (' . TimeStampResp::statusName($resp->status) . ')');
            }
            $tokenDer = $resp->token ?? throw Der::fail('TimeStampResp contains no timeStampToken');
        }
        $sd = SignedData::parse($tokenDer);
        if ($sd->eContentType !== Oid::TST_INFO) {
            throw Der::fail("encapContentInfo is not id-ct-TSTInfo ({$sd->eContentType})");
        }
        $eContent = $sd->eContent ?? throw Der::fail('encapContentInfo has no eContent');
        Der::assertStrict($eContent);
        $tst = TstInfo::parse($eContent);
        if ($tst->version !== 1) {
            throw Der::fail("TSTInfo.version must be v1, got {$tst->version}");
        }
        if (count($sd->signerInfos) !== 1) {
            throw Der::fail('Expected 1 SignerInfo, got ' . count($sd->signerInfos));
        }
        $si = SignerInfo::parse($sd->signerInfos[0]);
        if ($si->signedAttrs !== null) {
            Der::assertStrict($si->signedAttrs);
        }
        $certs = [];
        foreach ($sd->certificates as $c) {
            try {
                $certs[] = Cert::parse($c);
            } catch (VerificationException $e) {
                throw Der::fail('Malformed embedded certificate: ' . $e->getMessage());
            }
        }
        return ['tokenDer' => $tokenDer, 'tstDer' => $eContent, 'si' => $si, 'tst' => $tst, 'certs' => $certs];
    }

    public static function findSigner(array $pt): Cert
    {
        if ($pt['certs'] === []) {
            throw Der::fail('SignedData contains no embedded certificates');
        }
        $si = $pt['si'];
        if ($si->sidSerial !== null) {
            foreach ($pt['certs'] as $c) {
                if (Der::intEq($c->serial, $si->sidSerial) && $c->issuer === $si->sidIssuer) {
                    return $c;
                }
            }
            throw Der::fail('TSU signer certificate (serial=' . Der::intHex($si->sidSerial) . ') not found in token');
        }
        foreach ($pt['certs'] as $c) {
            if ($c->ski !== null && $c->ski !== '' && hash_equals($c->ski, (string) $si->sidSki)) {
                return $c;
            }
        }
        throw Der::fail('TSU signer certificate matching SKI not found in token');
    }

    private static function checkSignerKey(PubKey $key, string $family): void
    {
        if ($key->family === 'rsa') {
            if ($family !== 'rsa') {
                throw Der::fail('signatureAlgorithm requires an EC key but the signer key is not EC');
            }
            if ($key->rsaBits < Config::MIN_RSA_BITS || $key->rsaBits > Config::MAX_RSA_BITS) {
                throw Der::fail("RSA key size {$key->rsaBits} outside " . Config::MIN_RSA_BITS . '-' . Config::MAX_RSA_BITS);
            }
            return;
        }
        if ($key->family === 'ec') {
            if ($family !== 'ec') {
                throw Der::fail('signatureAlgorithm requires an RSA key but the signer key is not RSA');
            }
            if (!in_array($key->curve, Sig::CURVES, true)) {
                throw Der::fail("Unsupported EC curve {$key->curve}");
            }
            return;
        }
        throw Der::fail("Unsupported signer public key type {$key->description}");
    }

    /** @param list<Node> $isr */
    private static function issuerSerialMatches(array $isr, Cert $signer): bool
    {
        if (count($isr) !== 2) {
            return false;
        }
        try {
            $gns = $isr[0]->seq('IssuerSerial.issuer');
            if (count($gns) !== 1 || !$gns[0]->isCtx(4) || !$gns[0]->constructed) {
                return false;
            }
            $name = $gns[0]->explicit('directoryName');
            return $name->full === $signer->issuer && Der::intEq($isr[1]->int('IssuerSerial.serialNumber'), $signer->serial);
        } catch (VerificationException) {
            return false;
        }
    }

    /** @param list<Cert> $certs */
    private static function verifyEss(Node $value, Cert $signer, array $certs): void
    {
        try {
            $scv2 = $value->seq('SigningCertificateV2');
        } catch (VerificationException) {
            throw Der::fail('Malformed SigningCertificateV2');
        }
        if ($scv2 === []) {
            throw Der::fail('Malformed SigningCertificateV2');
        }
        try {
            $entries = $scv2[0]->seq('SigningCertificateV2.certs');
        } catch (VerificationException $e) {
            throw Der::fail('Malformed SigningCertificateV2: ' . $e->getMessage());
        }
        if ($entries === []) {
            throw Der::fail('SigningCertificateV2 contains no ESSCertIDv2 entries');
        }
        foreach ($entries as $idx => $entry) {
            try {
                $ess = $entry->seq('ESSCertIDv2');
            } catch (VerificationException) {
                throw Der::fail('Malformed ESSCertIDv2 entry');
            }
            if ($ess === []) {
                throw Der::fail('Malformed ESSCertIDv2 entry');
            }
            $k = 0;
            $h = HashSpec::byName('sha256');
            if ($ess[0]->isUniv(Node::SEQUENCE)) {
                $alg = $ess[0]->algOid('ESSCertIDv2.hashAlgorithm');
                $h = HashSpec::byOid($alg) ?? throw Der::fail("Disallowed ESSCertIDv2 hash algorithm OID: {$alg}");
                $k++;
            }
            if ($k >= count($ess)) {
                throw Der::fail('Malformed ESSCertIDv2 entry');
            }
            $certHash = $ess[$k++]->octets('ESSCertIDv2.certHash');
            if (strlen($certHash) !== $h->size) {
                throw Der::fail('ESSCertIDv2 certHash length does not match its hash algorithm');
            }
            $issuerSerial = null;
            if ($k < count($ess)) {
                $issuerSerial = $ess[$k++]->seq('ESSCertIDv2.issuerSerial');
            }
            if ($k !== count($ess)) {
                throw Der::fail('Malformed ESSCertIDv2 entry');
            }
            if ($idx === 0) {
                if (!hash_equals($h->digest($signer->raw), $certHash)) {
                    throw Der::fail('ESSCertIDv2 certificate hash does not match TSU certificate');
                }
                if ($issuerSerial !== null && !self::issuerSerialMatches($issuerSerial, $signer)) {
                    throw Der::fail('ESSCertIDv2 issuerSerial does not match TSU certificate');
                }
                continue;
            }
            $any = false;
            foreach ($certs as $c) {
                if (hash_equals($h->digest($c->raw), $certHash)) {
                    $any = true;
                }
            }
            if (!$any) {
                throw Der::fail('ESSCertIDv2 entry does not match any embedded certificate');
            }
        }
    }

    private static function pickAttr(SignerInfo $si, string $oid, string $label): Node
    {
        $found = array_values(array_filter($si->attrs, static fn (array $a) => $a['type'] === $oid));
        if (count($found) !== 1 || count($found[0]['values']) !== 1) {
            throw Der::fail("CMS signedAttrs must contain exactly one single-valued {$label} attribute");
        }
        return $found[0]['values'][0];
    }

    public static function verifyCmsSignature(array $pt, Cert $signer): void
    {
        $si = $pt['si'];
        $h = HashSpec::byOid($si->digestAlg) ?? throw Der::fail("Disallowed CMS digest algorithm OID: {$si->digestAlg}");
        $alg = Sig::byOid($si->sigAlg) ?? throw Der::fail("Disallowed CMS signature algorithm OID: {$si->sigAlg}");
        if ($alg[1] !== null && $alg[1] !== $h) {
            throw Der::fail("CMS digestAlgorithm ({$h->name}) mismatches signatureAlgorithm");
        }
        self::checkSignerKey($signer->key, $alg[0]);
        if ($si->signedAttrs === null || $si->attrs === []) {
            throw Der::fail('CMS SignerInfo missing required signedAttrs');
        }
        $ct = self::pickAttr($si, Oid::CONTENT_TYPE, 'content-type');
        $md = self::pickAttr($si, Oid::MESSAGE_DIGEST, 'message-digest');
        $scv2 = self::pickAttr($si, Oid::SIGNING_CERT_V2, 'SigningCertificateV2');
        $ctOid = null;
        try {
            $ctOid = $ct->oid('content-type');
        } catch (VerificationException) {
        }
        if ($ctOid !== Oid::TST_INFO) {
            throw Der::fail('Signed content-type attribute is not id-ct-TSTInfo');
        }
        if (!hash_equals($h->digest($pt['tstDer']), $md->octets('message-digest'))) {
            throw Der::fail('CMS message-digest does not match TSTInfo DER');
        }
        self::verifyEss($scv2, $signer, $pt['certs']);
        if (!Sig::verifyRaw($signer->key, $alg[0], $h, $si->signedAttrs, $si->signature)) {
            throw Der::fail('Cryptographic signature verification failed');
        }
    }

    // ── Step 5: TSU profile ─────────────────────────────────────────────────

    private static function checkTsuProfile(Cert $tsu, DateTimeImmutable $genTime): void
    {
        if ($tsu->isCa()) {
            throw Der::fail('TSU certificate has BasicConstraints CA=TRUE');
        }
        if ($tsu->hasKu(Cert::KU_DIGITAL_SIGNATURE) === false && $tsu->hasKu(Cert::KU_CONTENT_COMMITMENT) === false) {
            throw Der::fail('TSU KeyUsage lacks digitalSignature/contentCommitment');
        }
        $eku = $tsu->exts[Oid::EXT_EKU] ?? throw Der::fail('TSU certificate missing ExtendedKeyUsage');
        if (!$eku['critical']) {
            throw Der::fail('TSU ExtendedKeyUsage is not marked critical');
        }
        if ($tsu->eku === null || count($tsu->eku) !== 1 || $tsu->eku[0] !== Oid::EKU_TIME_STAMPING) {
            throw Der::fail('TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping');
        }
        if (!$tsu->validAt($genTime)) {
            throw Der::fail('genTime ' . Der::fmtMillis($genTime) . ' outside TSU validity [' . Der::fmtSeconds($tsu->notBefore) . ', '
                . Der::fmtSeconds($tsu->notAfter) . ']');
        }
    }

    // ── Step 6: depth-first chain building with bounded AIA caIssuers fetching ──

    /**
     * @param list<string> $warnings
     * @return array{0:bool,1:list<string>} skip flag and the validated addresses to dial (text form)
     */
    private static function policySkip(Net $net, string $kind, string $url, array &$warnings): array
    {
        [$reason, $addrs] = $net->policyCheck($url);
        if ($reason === null) {
            return [false, $addrs];
        }
        $warnings[] = "Skipped {$kind} URL {$url}: {$reason}";
        return [true, []];
    }

    /**
     * @param list<Cert> $embedded
     * @param list<string> $warnings
     * @return array{0:Cert,1:int} issuer of the TSU certificate and chain length
     */
    private static function verifyChain(Cert $tsu, array $embedded, Cert $root, DateTimeImmutable $genTime, bool $allowAia, Net $net, array &$warnings): array
    {
        if ($root->bcCa === null) {
            throw Der::fail('Trust anchor missing BasicConstraints');
        }
        if (!$root->bcCa) {
            throw Der::fail('Trust anchor BasicConstraints CA is FALSE');
        }
        if ($root->hasKu(Cert::KU_KEY_CERT_SIGN) === false) {
            throw Der::fail('Trust anchor KeyUsage missing keyCertSign');
        }
        if (!$root->validAt($genTime)) {
            throw Der::fail('genTime outside Root CA validity window');
        }
        if (!$root->issuedBy($root)) {
            throw Der::fail('Root CA self-signature invalid');
        }
        $pool = [];
        $known = [$tsu->raw => true, $root->raw => true];
        foreach ($embedded as $c) {
            if (!isset($known[$c->raw])) {
                $known[$c->raw] = true;
                $pool[] = $c;
            }
        }
        $fetched = [];
        $budget = Config::MAX_AIA_FETCHES;
        $transportError = null;

        $fetchAia = static function (Cert $cur) use ($net, &$warnings, &$pool, &$known, &$fetched, &$budget, &$transportError): bool {
            $added = false;
            foreach ($cur->aiaCaIssuers as $url) {
                if (isset($fetched[$url])) {
                    continue;
                }
                $fetched[$url] = true;
                try {
                    [$skip, $addrs] = self::policySkip($net, 'AIA caIssuers', $url, $warnings);
                    if ($skip) {
                        continue;
                    }
                    if ($budget <= 0) {
                        break;
                    }
                    $budget--;
                    $raw = $net->fetch('GET', $url, Config::MAX_HTTP_BYTES, null, null, $addrs === [] ? null : $addrs);
                } catch (TransportException $e) {
                    $transportError = $e->getMessage();
                    continue;
                }
                try {
                    $bundle = Cert::parseBundle($raw);
                } catch (VerificationException $e) {
                    $warnings[] = "Ignored unusable AIA caIssuers response ({$url}): " . $e->getMessage();
                    continue;
                }
                $fresh = false;
                foreach ($bundle as $c) {
                    if (!isset($known[$c->raw])) {
                        $known[$c->raw] = true;
                        $pool[] = $c;
                        $fresh = true;
                    }
                }
                if ($fresh) {
                    $warnings[] = "Fetched missing intermediate CA via AIA caIssuers ({$url})";
                    $added = true;
                }
            }
            return $added;
        };

        $rootPathLen = $root->bcPathLen;
        $dfs = static function (Cert $cur, array $chain) use (&$dfs, &$pool, $root, $rootPathLen, $genTime, $allowAia, $fetchAia): ?array {
            $intermediates = count($chain) - 1;
            if ($cur->issuedBy($root) && ($rootPathLen === null || $intermediates <= $rootPathLen)) {
                return [...$chain, $root];
            }
            if ($intermediates >= Config::MAX_CHAIN_INTERMEDIATES) {
                return null;
            }
            $tried = [];
            while (true) {
                foreach ($pool as $cand) {
                    $id = spl_object_id($cand);
                    if (isset($tried[$id]) || in_array($cand, $chain, true) || $cand->subject !== $cur->issuer) {
                        continue;
                    }
                    $tried[$id] = true;
                    if (!$cur->issuedBy($cand) || !$cand->isCa() || ($cand->bcPathLen !== null && $intermediates > $cand->bcPathLen)
                        || $cand->hasKu(Cert::KU_KEY_CERT_SIGN) === false || !$cand->validAt($genTime)) {
                        continue;
                    }
                    $found = $dfs($cand, [...$chain, $cand]);
                    if ($found !== null) {
                        return $found;
                    }
                }
                if (!$allowAia || !$fetchAia($cur)) {
                    return null;
                }
            }
        };

        $chain = $dfs($tsu, [$tsu]);
        if ($chain === null) {
            if ($transportError !== null) {
                throw new TransportException("Cannot build X.509 chain: AIA caIssuers fetch failed: {$transportError}");
            }
            throw Der::fail('Cannot build verified X.509 chain from TSU certificate to trust anchor');
        }
        return [$chain[1], count($chain)];
    }

    // ── Step 7a: OCSP (RFC 6960) ────────────────────────────────────────────

    private static function ocspStatusName(int $s): string
    {
        return [1 => 'MALFORMED_REQUEST', 2 => 'INTERNAL_ERROR', 3 => 'TRY_LATER', 5 => 'SIG_REQUIRED', 6 => 'UNAUTHORIZED'][$s] ?? "status({$s})";
    }

    private static function matchesResponderId(Cert $c, Node $rid): bool
    {
        if ($rid->cls !== Node::CONTEXT) {
            return false;
        }
        try {
            $inner = $rid->explicit('ResponderID');
            return match ($rid->tag) {
                1 => $inner->full === $c->subject,
                2 => hash_equals(hash('sha1', $c->spkiBits, true), $inner->octets('KeyHash')),
                default => false,
            };
        } catch (VerificationException) {
            return false;
        }
    }

    /** @param list<Node> $embedded */
    private static function resolveOcspSigner(Node $rid, array $embedded, Cert $issuer, DateTimeImmutable $now): Cert
    {
        if (self::matchesResponderId($issuer, $rid)) {
            return $issuer;
        }
        foreach ($embedded as $raw) {
            try {
                $cand = Cert::parse($raw->full);
            } catch (VerificationException) {
                continue;
            }
            if (!self::matchesResponderId($cand, $rid)) {
                continue;
            }
            if (!$cand->issuedBy($issuer)) {
                throw Der::fail('OCSP responder certificate is not issued by the TSU issuer');
            }
            if (!$cand->validAt($now)) {
                throw Der::fail('OCSP responder certificate expired or not yet valid');
            }
            if ($cand->hasKu(Cert::KU_DIGITAL_SIGNATURE) === false) {
                throw Der::fail('OCSP responder certificate missing digitalSignature KeyUsage');
            }
            if ($cand->eku === null) {
                throw Der::fail('OCSP responder certificate missing ExtendedKeyUsage');
            }
            if (!in_array(Oid::EKU_OCSP_SIGNING, $cand->eku, true)) {
                throw Der::fail('OCSP responder certificate missing id-kp-OCSPSigning EKU');
            }
            if (!isset($cand->exts[Oid::OCSP_NO_CHECK])) {
                throw Der::fail('OCSP responder certificate missing id-pkix-ocsp-nocheck extension');
            }
            return $cand;
        }
        throw Der::fail('No valid OCSP responder certificate matching ResponderID');
    }

    /**
     * @param list<string> $pinnedAddresses validated addresses to dial (empty = normal resolution)
     * @return array<string,mixed>
     */
    private static function checkOcsp(Cert $tsu, Cert $issuer, string $url, Net $net, array $pinnedAddresses = []): array
    {
        $nameHash = hash('sha1', $issuer->subject, true);
        $keyHash = hash('sha1', $issuer->spkiBits, true);
        $certId = Der::seq(Der::seq(Der::encodeOid(Oid::SHA1), "\x05\x00"), Der::tlv(0x04, $nameHash), Der::tlv(0x04, $keyHash), Der::uint($tsu->serial));
        $req = Der::seq(Der::seq(Der::seq(Der::seq($certId))));
        $body = $net->fetch('POST', $url, Config::MAX_HTTP_BYTES, $req, 'application/ocsp-request', $pinnedAddresses === [] ? null : $pinnedAddresses);

        try {
            $resp = Der::readOne($body, 'OCSPResponse')->seq('OCSPResponse');
        } catch (VerificationException $e) {
            throw Der::fail('Malformed OCSPResponse DER: ' . $e->getMessage());
        }
        if ($resp === [] || !$resp[0]->isUniv(Node::ENUMERATED)) {
            throw Der::fail('Malformed OCSPResponse DER: missing responseStatus');
        }
        $status = strlen($resp[0]->body) === 1 ? ord($resp[0]->body) : -1;
        if ($status !== 0) {
            throw Der::fail('OCSP responder returned non-successful status: ' . self::ocspStatusName($status));
        }
        if (count($resp) < 2 || !$resp[1]->isCtx(0)) {
            throw Der::fail('Malformed OCSPResponse DER: missing responseBytes');
        }
        $rb = $resp[1]->explicit('responseBytes')->seq('ResponseBytes');
        if (count($rb) !== 2) {
            throw Der::fail('Malformed OCSPResponse DER: malformed responseBytes');
        }
        $rtype = $rb[0]->oid('responseType');
        if ($rtype !== Oid::OCSP_BASIC) {
            throw Der::fail("Unsupported OCSP responseType {$rtype}");
        }
        try {
            $basic = Der::readOne($rb[1]->octets('response'), 'BasicOCSPResponse')->seq('BasicOCSPResponse');
        } catch (VerificationException $e) {
            throw Der::fail('Malformed BasicOCSPResponse: ' . $e->getMessage());
        }
        if (count($basic) < 3) {
            throw Der::fail('Malformed BasicOCSPResponse: missing fields');
        }
        $tbs = $basic[0];
        $sigAlg = $basic[1]->algOid('BasicOCSPResponse.signatureAlgorithm');
        $sig = $basic[2]->bits('BasicOCSPResponse.signature');
        $certs = count($basic) > 3 && $basic[3]->isCtx(0) ? $basic[3]->explicit('certs')->seq('certs') : [];
        try {
            $rd = $tbs->seq('ResponseData');
        } catch (VerificationException $e) {
            throw Der::fail('Malformed OCSP ResponseData: ' . $e->getMessage());
        }
        $i = $rd !== [] && $rd[0]->isCtx(0) ? 1 : 0;
        if (count($rd) < $i + 3) {
            throw Der::fail('Malformed OCSP ResponseData: missing fields');
        }
        $rid = $rd[$i];
        Der::parseTime($rd[$i + 1], 'producedAt');
        $responses = $rd[$i + 2]->seq('responses');

        $now = Der::now();
        $signer = self::resolveOcspSigner($rid, $certs, $issuer, $now);
        $a = Sig::bound($sigAlg) ?? throw Der::fail("Disallowed OCSP signature hash algorithm: {$sigAlg}");
        if (!Sig::verifyRaw($signer->key, $a[0], $a[1], $tbs->full, $sig)) {
            throw Der::fail('Cryptographic signature verification failed');
        }
        if (count($responses) !== 1) {
            throw Der::fail('OCSP response must contain exactly one SingleResponse, got ' . count($responses));
        }
        $sr = $responses[0]->seq('SingleResponse');
        if (count($sr) < 3) {
            throw Der::fail('Malformed SingleResponse');
        }
        $cid = $sr[0]->seq('CertID');
        try {
            $cidOk = count($cid) === 4 && $cid[0]->algOid('CertID.hashAlgorithm') === Oid::SHA1
                && hash_equals($nameHash, $cid[1]->octets('issuerNameHash'))
                && hash_equals($keyHash, $cid[2]->octets('issuerKeyHash'))
                && Der::intEq($cid[3]->int('serialNumber'), $tsu->serial);
        } catch (VerificationException) {
            $cidOk = false;
        }
        if (!$cidOk) {
            throw Der::fail('OCSP response CertID does not match TSU certificate and issuer');
        }
        $certStatus = $sr[1];
        $thisUpdate = Der::parseTime($sr[2], 'thisUpdate');
        $nextUpdate = null;
        foreach (array_slice($sr, 3) as $n) {
            if ($n->isCtx(0)) {
                $nextUpdate = Der::parseTime($n->explicit('nextUpdate'), 'nextUpdate');
            }
        }
        if ($thisUpdate > Der::skew($now, 1)) {
            throw Der::fail('OCSP thisUpdate missing or in the future');
        }
        if ($nextUpdate === null) {
            throw Der::fail('OCSP response missing mandatory nextUpdate');
        }
        if (Der::skew($now, -1) > $nextUpdate) {
            throw Der::fail('OCSP response expired at ' . Der::fmtSeconds($nextUpdate));
        }
        if ($certStatus->cls !== Node::CONTEXT || $certStatus->tag > 2) {
            throw Der::fail('Unrecognized OCSP certStatus');
        }
        if ($certStatus->tag === 1) {
            $at = '';
            try {
                $ri = $certStatus->children('RevokedInfo');
                if ($ri !== []) {
                    $at = Der::fmtSeconds(Der::parseTime($ri[0], 'revocationTime'));
                }
            } catch (VerificationException) {
            }
            throw Der::fail("TSU certificate is REVOKED via OCSP (at {$at})");
        }
        if ($certStatus->tag === 2) {
            throw Der::fail('OCSP responder returned UNKNOWN status for TSU certificate');
        }
        return ['method' => 'ocsp', 'status' => 'good', 'source' => $url, 'thisUpdate' => Der::fmtSeconds($thisUpdate),
            'nextUpdate' => Der::fmtSeconds($nextUpdate), 'fallbackUsed' => false];
    }

    // ── Step 7b: CRL ────────────────────────────────────────────────────────

    private static function checkIdp(string $value): void
    {
        foreach (Der::readOne($value, 'IssuingDistributionPoint')->seq('IssuingDistributionPoint') as $f) {
            $restricts = match ($f->tag) {
                0 => true,
                1 => false,
                2, 4, 5 => $f->body !== '' && $f->body[0] !== "\0",
                3 => strlen($f->body) > 1 && trim(substr($f->body, 1), "\0") !== '',
                default => true,
            };
            if ($f->cls !== Node::CONTEXT || $restricts) {
                throw Der::fail('CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)');
            }
        }
    }

    /** @return array<string,mixed> */
    private static function checkCrl(Cert $tsu, Cert $issuer, string $raw, string $source, bool $fallback): array
    {
        $malformed = "Malformed CRL ({$source}): ";
        $der = $raw;
        $nextUpdate = null;
        $revoked = [];
        $exts = [];
        try {
            if (str_contains($raw, '-----BEGIN X509 CRL-----')) {
                $blocks = Der::pemBlocks($raw, 'X509 CRL');
                if ($blocks === []) {
                    throw Der::fail($malformed . 'no PEM block');
                }
                $der = $blocks[0];
            }
            $top = Der::readOne($der, 'CertificateList')->seq('CertificateList');
            if (count($top) !== 3) {
                throw Der::fail('unexpected number of fields');
            }
            $tbsNode = $top[0];
            $sigAlg = $top[1]->algOid('CertificateList.signatureAlgorithm');
            $sig = $top[2]->bits('CertificateList.signature');
            $tbs = $tbsNode->seq('TBSCertList');
            $i = $tbs !== [] && $tbs[0]->isUniv(Node::INTEGER) ? 1 : 0;
            if (count($tbs) < $i + 3) {
                throw Der::fail('TBSCertList: missing fields');
            }
            $tbs[$i]->algOid('TBSCertList.signature');
            $tbs[$i + 1]->seq('TBSCertList.issuer');
            $issuerDer = $tbs[$i + 1]->full;
            $thisUpdate = Der::parseTime($tbs[$i + 2], 'thisUpdate');
            foreach (array_slice($tbs, $i + 3) as $n) {
                if ($n->isUniv(Node::UTC_TIME) || $n->isUniv(Node::GENERALIZED_TIME)) {
                    $nextUpdate = Der::parseTime($n, 'nextUpdate');
                } elseif ($n->isUniv(Node::SEQUENCE)) {
                    foreach ($n->children('revokedCertificates') as $rc) {
                        $k = $rc->seq('RevokedCertificate');
                        if (count($k) < 2) {
                            throw Der::fail('RevokedCertificate: malformed');
                        }
                        $revoked[] = [$k[0]->int('userCertificate'), Der::parseTime($k[1], 'revocationDate')];
                    }
                } elseif ($n->isCtx(0)) {
                    foreach ($n->explicit('crlExtensions')->seq('Extensions') as $e) {
                        $f = $e->seq('Extension');
                        if (count($f) < 2) {
                            throw Der::fail('Extension: malformed');
                        }
                        $exts[] = [$f[0]->oid('Extension.extnID'), $f[count($f) - 1]->octets('extnValue')];
                    }
                } else {
                    throw Der::fail('TBSCertList: unexpected field');
                }
            }
        } catch (VerificationException $e) {
            if (str_starts_with($e->getMessage(), 'Malformed CRL')) {
                throw $e;
            }
            throw Der::fail($malformed . $e->getMessage());
        }

        if ($issuerDer !== $issuer->subject) {
            throw Der::fail('CRL issuer does not match TSU issuer subject');
        }
        if ($issuer->hasKu(Cert::KU_CRL_SIGN) === false) {
            throw Der::fail('TSU issuer certificate missing cRLSign KeyUsage');
        }
        $a = Sig::bound($sigAlg) ?? throw Der::fail("Disallowed CRL signature hash algorithm: {$sigAlg}");
        if (!Sig::verifyRaw($issuer->key, $a[0], $a[1], $tbsNode->full, $sig)) {
            throw Der::fail('CRL signature is NOT valid under issuer CA');
        }
        foreach ($exts as [$oid]) {
            if ($oid === Oid::EXT_DELTA_CRL) {
                throw Der::fail('Delta CRL is not accepted as a full revocation list');
            }
        }
        foreach ($exts as [$oid, $value]) {
            if ($oid === Oid::EXT_IDP) {
                self::checkIdp($value);
            }
        }
        $now = Der::now();
        if ($thisUpdate > Der::skew($now, 1)) {
            throw Der::fail('CRL thisUpdate is in the future');
        }
        if ($nextUpdate === null) {
            throw Der::fail('CRL missing mandatory nextUpdate');
        }
        if (Der::skew($now, -1) > $nextUpdate) {
            throw Der::fail('CRL expired at ' . Der::fmtSeconds($nextUpdate));
        }
        foreach ($revoked as [$serial, $at]) {
            if (Der::intEq($serial, $tsu->serial)) {
                throw Der::fail('TSU certificate is REVOKED in CRL (at ' . Der::fmtSeconds($at) . ')');
            }
        }
        return ['method' => 'crl', 'status' => 'good', 'source' => $source, 'thisUpdate' => Der::fmtSeconds($thisUpdate),
            'nextUpdate' => Der::fmtSeconds($nextUpdate), 'fallbackUsed' => $fallback];
    }

    /**
     * override → first certificate-embedded URL (subject to network policy) → default.
     * @param list<string> $embedded
     * @param list<string> $warnings
     */
    /**
     * @return array{0:string,1:list<string>} the URL and its validated addresses (empty when the URL
     * did not come from the policy check: override or built-in default)
     */
    private static function selectUrl(Net $net, ?string $over, array $embedded, string $kind, string $def, array &$warnings): array
    {
        if ($over !== null && $over !== '') {
            return [$over, []];
        }
        if ($embedded !== []) {
            [$skip, $addrs] = self::policySkip($net, $kind, $embedded[0], $warnings);
            if (!$skip) {
                return [$embedded[0], $addrs];
            }
        }
        return [$def, []];
    }

    // ── VERIFY ──────────────────────────────────────────────────────────────

    private static function reject(VerifyResult $res, int $exit, string $category, string $step, string $msg): VerifyResult
    {
        $res->valid = false;
        $res->exitCode = $exit;
        if (in_array($step, self::CHECK_STEPS, true)) {
            $res->checks[$step] = ['passed' => false, 'detail' => $msg];
        }
        $res->error = ['category' => $category, 'step' => $step, 'message' => $msg];
        return $res;
    }

    /** @param array<string,mixed> $o */
    public static function verify(array $o): VerifyResult
    {
        $res = new VerifyResult();
        $bad = Options::check($o, self::SPEC);
        if ($bad !== null) {
            return self::reject($res, 1, 'usage', 'input', $bad);
        }
        $token = $o['token'] ?? null;
        if ($token === null) {
            return self::reject($res, 1, 'usage', 'input', 'token is required');
        }
        if (Options::inputCount($o) !== 1) {
            return self::reject($res, 1, 'usage', 'input', 'Specify exactly one of data, stream, or digest');
        }
        $expectedNonce = null;
        $nonce = $o['nonce'] ?? null;
        if ($nonce !== null) {
            if (preg_match(self::NONCE_RE, $nonce) !== 1) {
                return self::reject($res, 1, 'usage', 'input', "Invalid nonce hex: '{$nonce}'");
            }
            $expectedNonce = Der::uintFromHex(preg_replace('/^0[xX]/', '', $nonce));
        }
        foreach (['ocspUrl', 'crlUrl'] as $label) {
            if (($o[$label] ?? null) !== null && !Net::isHttpUrl($o[$label])) {
                return self::reject($res, 1, 'usage', 'input', "Invalid {$label}: unsupported URL scheme");
            }
        }
        $ca = $o['ca'] ?? null;
        $offlineCrl = $o['offlineCrl'] ?? null;
        $offline = $o['offline'] ?? false;
        if ($offline && ($ca === null || $offlineCrl === null)) {
            return self::reject($res, 1, 'usage', 'input', 'Offline mode requires ca and offlineCrl');
        }
        try {
            $timeout = Options::timeout($o['timeout'] ?? null);
        } catch (\InvalidArgumentException $e) {
            return self::reject($res, 1, 'usage', 'input', $e->getMessage());
        }
        $policy = $o['policyOid'] ?? Config::DEFAULT_POLICY_OID;
        $net = new Net($o['allowHttp'] ?? false, $o['allowPrivateNetwork'] ?? false, $timeout, $o['transport'] ?? null);

        if ($ca !== null) {
            try {
                $root = Cert::parseAuto($ca);
            } catch (VerificationException $e) {
                return self::reject($res, 1, 'usage', 'trustAnchor', 'Cannot parse Root CA certificate: ' . $e->getMessage());
            }
        } else {
            try {
                $raw = $net->fetch('GET', Config::DEFAULT_CA_URL, Config::MAX_HTTP_BYTES);
            } catch (TransportException $e) {
                return self::reject($res, 1, 'transport', 'trustAnchor', 'Cannot fetch Root CA: ' . $e->getMessage());
            }
            try {
                $root = Cert::parseAuto($raw);
            } catch (VerificationException $e) {
                return self::reject($res, 2, 'verification', 'trustAnchor', 'Cannot parse fetched Root CA certificate: ' . $e->getMessage());
            }
            $got = hash('sha256', $root->spki);
            if (!hash_equals(Config::DEFAULT_ROOT_SPKI_PIN, $got)) {
                return self::reject($res, 2, 'verification', 'trustAnchor',
                    "Auto-fetched Root CA SPKI pin mismatch: got={$got} expected=" . Config::DEFAULT_ROOT_SPKI_PIN);
            }
        }

        $step = 'structure';
        try {
            $pt = self::parseToken($token);
            $tst = $pt['tst'];
            $res->serial = Der::intHex($tst->serial);
            $res->genTime = Der::fmtMillis($tst->genTime);
            $res->checks['structure'] = ['passed' => true, 'detail' => 'valid CMS SignedData / TSTInfo'];

            $step = 'cmsSignature';
            $signer = self::findSigner($pt);
            self::verifyCmsSignature($pt, $signer);
            $res->checks['cmsSignature'] = ['passed' => true, 'detail' => 'CMS signature & ESSCertIDv2 valid'];

            $step = 'messageImprint';
            $h = HashSpec::byOid($tst->imprintAlg) ?? throw Der::fail("Unsupported messageImprint hash OID: {$tst->imprintAlg}");
            $res->hashAlgorithm = $h->label;
            $res->imprint = bin2hex($tst->hashedMessage);
            try {
                $expected = $h->hashInput($o['data'] ?? null, $o['stream'] ?? null, $o['digest'] ?? null);
            } catch (InputReadException $e) {
                return self::reject($res, 1, 'io', 'messageImprint', $e->getMessage());
            }
            $expectedHex = bin2hex($expected);
            if (!hash_equals($tst->hashedMessage, $expected)) {
                throw Der::fail("messageImprint mismatch: token={$res->imprint} input={$expectedHex}");
            }
            $res->checks['messageImprint'] = ['passed' => true, 'detail' => "{$h->label} matches (" . substr($expectedHex, 0, 16) . '...)'];

            $step = 'policyAndNonce';
            $res->policy = $tst->policy;
            $res->nonce = $tst->nonce !== null ? Der::intHex($tst->nonce) : null;
            if ($tst->policy !== $policy) {
                throw Der::fail("Policy OID mismatch: token={$tst->policy} expected={$policy}");
            }
            if ($expectedNonce !== null) {
                $expHex = Der::intHex($expectedNonce);
                if ($tst->nonce === null || !Der::intEq($tst->nonce, $expectedNonce)) {
                    throw Der::fail("Nonce mismatch: expected={$expHex} token=" . ($tst->nonce !== null ? Der::intHex($tst->nonce) : 'none'));
                }
                $nonceNote = 'nonce=' . str_pad($expHex, 16, '0', STR_PAD_LEFT);
            } else {
                $nonceNote = $tst->nonce !== null ? 'nonce=present (unchecked)' : 'nonce=none (unchecked)';
            }
            $res->checks['policyAndNonce'] = ['passed' => true, 'detail' => "policy={$tst->policy}, {$nonceNote}"];

            $step = 'tsuProfile';
            self::checkTsuProfile($signer, $tst->genTime);
            $res->checks['tsuProfile'] = ['passed' => true, 'detail' => "CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at {$res->genTime}"];

            $step = 'certChain';
            [$issuer, $chainLen] = self::verifyChain($signer, $pt['certs'], $root, $tst->genTime, $offlineCrl === null && !$offline, $net, $res->warnings);
            $rootSubject = Der::rfc4514($root->subject);
            $res->chainLength = $chainLen;
            $res->rootSubject = $rootSubject;
            $res->checks['certChain'] = ['passed' => true, 'detail' => "{$chainLen}-cert chain verified against {$rootSubject}"];

            $step = 'revocation';
            if ($offlineCrl !== null) {
                $rev = self::checkCrl($signer, $issuer, $offlineCrl, 'offline-memory', false);
            } else {
                [$target, $targetAddrs] = self::selectUrl($net, $o['ocspUrl'] ?? null, $signer->aiaOcsp, 'AIA OCSP', Config::DEFAULT_OCSP_URL, $res->warnings);
                try {
                    $rev = self::checkOcsp($signer, $issuer, $target, $net, $targetAddrs);
                } catch (TransportException $te) {
                    [$crlTarget, $crlAddrs] = self::selectUrl($net, $o['crlUrl'] ?? null, $signer->crlDps, 'CRL distribution point', Config::DEFAULT_CRL_URL, $res->warnings);
                    $res->warnings[] = 'OCSP transport unavailable (' . $te->getMessage() . "); fell back to CRL {$crlTarget}";
                    $crl = $net->fetch('GET', $crlTarget, Config::MAX_CRL_HTTP_BYTES, null, null, $crlAddrs === [] ? null : $crlAddrs);
                    $rev = self::checkCrl($signer, $issuer, $crl, $crlTarget, true);
                }
            }
            $res->revocation = $rev;
            $res->checks['revocation'] = ['passed' => true, 'detail' => $rev['method'] === 'ocsp'
                ? "OCSP good (thisUpdate={$rev['thisUpdate']}, nextUpdate={$rev['nextUpdate']})"
                : "CRL good ({$rev['source']}, nextUpdate={$rev['nextUpdate']})"];
            $res->valid = true;
            $res->exitCode = 0;
            $res->error = null;
            return $res;
        } catch (TransportException $e) {
            return self::reject($res, 1, 'transport', $step, $e->getMessage());
        } catch (VerificationException $e) {
            return self::reject($res, 2, 'verification', $step, $e->getMessage());
        } catch (Throwable $e) {
            return self::reject($res, 2, 'verification', $step, 'Internal error: ' . get_class($e) . ': ' . $e->getMessage());
        }
    }
}
