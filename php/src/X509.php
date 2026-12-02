<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use DateTimeImmutable;
use OpenSSLAsymmetricKey;

/** @internal Public key metadata plus the OpenSSL key handle for allowed algorithms. */
final class PubKey
{
    public function __construct(
        public readonly ?string $family,
        public readonly ?string $curve,
        public readonly int $rsaBits,
        public readonly string $description,
        public readonly ?OpenSSLAsymmetricKey $key,
    ) {}

    public static function load(string $spki): ?OpenSSLAsymmetricKey
    {
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $k = @openssl_pkey_get_public($pem);
        while (openssl_error_string() !== false) {
        }
        return $k === false ? null : $k;
    }
}

/** @internal */
final class Sig
{
    private const ALGS = [
        Oid::RSA_ENCRYPTION => ['rsa', null],
        Oid::RSA_SHA256 => ['rsa', 'sha256'],
        Oid::RSA_SHA384 => ['rsa', 'sha384'],
        Oid::RSA_SHA512 => ['rsa', 'sha512'],
        Oid::ECDSA_SHA256 => ['ec', 'sha256'],
        Oid::ECDSA_SHA384 => ['ec', 'sha384'],
        Oid::ECDSA_SHA512 => ['ec', 'sha512'],
    ];
    public const CURVES = [Oid::P256, Oid::P384, Oid::P521];

    /** @return array{0:string,1:?HashSpec}|null (key family, bound hash or null) of an allowed signature algorithm */
    public static function byOid(string $oid): ?array
    {
        $a = self::ALGS[$oid] ?? null;
        return $a === null ? null : [$a[0], $a[1] === null ? null : HashSpec::byName($a[1])];
    }

    /** @return array{0:string,1:HashSpec}|null hash-bound SHA-256/384/512 RSA or ECDSA signature algorithm */
    public static function bound(string $oid): ?array
    {
        $a = self::byOid($oid);
        return $a !== null && $a[1] !== null ? $a : null;
    }

    public static function verifyRaw(PubKey $key, string $family, HashSpec $h, string $data, string $sig): bool
    {
        if ($key->family !== $family || $key->key === null) {
            return false;
        }
        if ($family === 'ec' && !in_array($key->curve, self::CURVES, true)) {
            return false;
        }
        $algo = match ($h->name) {
            'sha384' => OPENSSL_ALGO_SHA384,
            'sha512' => OPENSSL_ALGO_SHA512,
            default => OPENSSL_ALGO_SHA256,
        };
        $ok = @openssl_verify($data, $sig, $key->key, $algo);
        while (openssl_error_string() !== false) {
        }
        return $ok === 1;
    }
}

/** @internal An X.509 certificate with the extensions the verifier needs, decoded once. */
final class Cert
{
    public const KU_DIGITAL_SIGNATURE = 0;
    public const KU_CONTENT_COMMITMENT = 1;
    public const KU_KEY_CERT_SIGN = 5;
    public const KU_CRL_SIGN = 6;

    public string $raw;
    public string $tbs;
    public string $serial;
    public string $sigAlg;
    public string $signature;
    public string $issuer;
    public string $subject;
    public string $spki;
    public string $spkiBits;
    public PubKey $key;
    public DateTimeImmutable $notBefore;
    public DateTimeImmutable $notAfter;
    /** @var array<string, array{critical:bool, value:string}> */
    public array $exts = [];
    /** null when BasicConstraints is absent */
    public ?bool $bcCa = null;
    public ?int $bcPathLen = null;
    public ?string $keyUsage = null;
    /** @var list<string>|null */
    public ?array $eku = null;
    public ?string $ski = null;
    /** @var list<string> */
    public array $aiaOcsp = [];
    /** @var list<string> */
    public array $aiaCaIssuers = [];
    /** @var list<string> */
    public array $crlDps = [];

    /** @param list<Node> $alg */
    private static function parseKey(array $alg, string $spki, string $bits): PubKey
    {
        $oid = $alg[0]->oid('SubjectPublicKeyInfo.algorithm');
        if ($oid === Oid::RSA_ENCRYPTION) {
            $k = Der::readOne($bits, 'RSAPublicKey')->seq('RSAPublicKey');
            if (count($k) !== 2) {
                throw Der::fail('RSAPublicKey: malformed');
            }
            $n = $k[0]->int('RSAPublicKey.modulus');
            $k[1]->int('RSAPublicKey.publicExponent');
            $bitLen = 0;
            if ((ord($n[0]) & 0x80) === 0) {
                $mag = ltrim($n, "\0");
                $bitLen = $mag === '' ? 0 : (strlen($mag) - 1) * 8 + strlen(decbin(ord($mag[0])));
            }
            return new PubKey('rsa', null, $bitLen, 'RSA', PubKey::load($spki));
        }
        if ($oid === Oid::EC_PUBLIC_KEY) {
            $curve = count($alg) > 1 ? $alg[1]->oid('ECParameters') : '';
            $key = null;
            if (in_array($curve, Sig::CURVES, true)) {
                $key = PubKey::load($spki);
                if ($key === null) {
                    throw Der::fail("invalid EC public key for curve {$curve}");
                }
            }
            return new PubKey('ec', $curve, 0, $curve, $key);
        }
        return new PubKey(null, null, 0, $oid, null);
    }

    /** @param list<Node> $names @return list<string> */
    private static function uris(array $names): array
    {
        $out = [];
        foreach ($names as $g) {
            if ($g->isCtx(6) && !$g->constructed) {
                $out[] = $g->body;
            }
        }
        return $out;
    }

    public static function parse(string $der): self
    {
        $top = Der::readOne($der, 'Certificate')->seq('Certificate');
        if (count($top) !== 3) {
            throw Der::fail('Certificate: malformed');
        }
        $tbs = $top[0]->seq('TBSCertificate');
        $i = $tbs !== [] && $tbs[0]->isCtx(0) ? 1 : 0;
        if (count($tbs) < $i + 6) {
            throw Der::fail('TBSCertificate: missing fields');
        }
        $validity = $tbs[$i + 3]->seq('Validity');
        if (count($validity) !== 2) {
            throw Der::fail('Validity: malformed');
        }
        $tbs[$i + 2]->seq('issuer');
        $tbs[$i + 4]->seq('subject');
        $spki = $tbs[$i + 5]->seq('SubjectPublicKeyInfo');
        if (count($spki) !== 2) {
            throw Der::fail('SubjectPublicKeyInfo: malformed');
        }
        $alg = $spki[0]->seq('SubjectPublicKeyInfo.algorithm');
        if ($alg === []) {
            throw Der::fail('SubjectPublicKeyInfo.algorithm: malformed');
        }
        $c = new self();
        $c->raw = $der;
        $c->tbs = $top[0]->full;
        $c->serial = $tbs[$i]->int('serialNumber');
        $c->sigAlg = $top[1]->algOid('Certificate.signatureAlgorithm');
        $c->signature = $top[2]->bits('Certificate.signature');
        $c->issuer = $tbs[$i + 2]->full;
        $c->subject = $tbs[$i + 4]->full;
        $c->spki = $tbs[$i + 5]->full;
        $c->spkiBits = $spki[1]->bits('subjectPublicKey');
        $c->key = self::parseKey($alg, $c->spki, $c->spkiBits);
        $c->notBefore = Der::parseTime($validity[0], 'notBefore');
        $c->notAfter = Der::parseTime($validity[1], 'notAfter');
        foreach (array_slice($tbs, $i + 6) as $n) {
            if ($n->isCtx(3)) {
                foreach ($n->explicit('extensions')->seq('Extensions') as $e) {
                    $f = $e->seq('Extension');
                    if (count($f) < 2 || count($f) > 3) {
                        throw Der::fail('Extension: malformed');
                    }
                    $oid = $f[0]->oid('Extension.extnID');
                    $critical = count($f) === 3 && $f[1]->bool('Extension.critical');
                    $value = $f[count($f) - 1]->octets('Extension.extnValue');
                    if (isset($c->exts[$oid])) {
                        throw Der::fail("certificate contains duplicate extension {$oid}");
                    }
                    $c->exts[$oid] = ['critical' => $critical, 'value' => $value];
                }
            } elseif (!$n->isCtx(1) && !$n->isCtx(2)) {
                throw Der::fail('TBSCertificate: unexpected field');
            }
        }
        $c->decodeExtensions();
        return $c;
    }

    private function decodeExtensions(): void
    {
        foreach ($this->exts as $oid => $e) {
            $v = Der::readOne($e['value'], (string) $oid);
            switch ((string) $oid) {
                case Oid::EXT_BASIC_CONSTRAINTS:
                    $ca = false;
                    $path = null;
                    foreach ($v->seq('BasicConstraints') as $n) {
                        if ($n->isUniv(Node::BOOLEAN)) {
                            $ca = $n->bool('BasicConstraints.cA');
                        } elseif ($n->isUniv(Node::INTEGER)) {
                            $p = Der::intCanon($n->body);
                            if ((ord($p[0]) & 0x80) !== 0 || strlen(ltrim($p, "\0")) > 4) {
                                throw Der::fail('BasicConstraints: invalid pathLenConstraint');
                            }
                            $path = Der::toLong($p);
                        } else {
                            throw Der::fail('BasicConstraints: malformed');
                        }
                    }
                    $this->bcCa = $ca;
                    $this->bcPathLen = $path;
                    break;
                case Oid::EXT_KEY_USAGE:
                    if (!$v->isUniv(Node::BIT_STRING) || $v->constructed || $v->body === '') {
                        throw Der::fail('KeyUsage: malformed');
                    }
                    $this->keyUsage = substr($v->body, 1);
                    break;
                case Oid::EXT_EKU:
                    $this->eku = array_map(static fn (Node $n) => $n->oid('KeyPurposeId'), $v->seq('ExtendedKeyUsage'));
                    break;
                case Oid::EXT_SKI:
                    $this->ski = $v->octets('SubjectKeyIdentifier');
                    break;
                case Oid::EXT_AIA:
                    foreach ($v->seq('AuthorityInfoAccess') as $ad) {
                        $k = $ad->seq('AccessDescription');
                        if (count($k) !== 2) {
                            throw Der::fail('AccessDescription: malformed');
                        }
                        $method = $k[0]->oid('accessMethod');
                        if ($method === Oid::AD_OCSP) {
                            array_push($this->aiaOcsp, ...self::uris([$k[1]]));
                        } elseif ($method === Oid::AD_CA_ISSUERS) {
                            array_push($this->aiaCaIssuers, ...self::uris([$k[1]]));
                        }
                    }
                    break;
                case Oid::EXT_CDP:
                    foreach ($v->seq('CRLDistributionPoints') as $dp) {
                        foreach ($dp->seq('DistributionPoint') as $f) {
                            if (!$f->isCtx(0)) {
                                continue;
                            }
                            foreach ($f->children('distributionPoint') as $name) {
                                if ($name->isCtx(0)) {
                                    array_push($this->crlDps, ...self::uris($name->children('fullName')));
                                }
                            }
                        }
                    }
                    break;
            }
        }
    }

    /** null when KeyUsage is absent. */
    public function hasKu(int $bit): ?bool
    {
        return $this->keyUsage === null ? null : Der::bitAt($this->keyUsage, $bit);
    }

    public function isCa(): bool
    {
        return $this->bcCa === true;
    }

    public function validAt(DateTimeImmutable $t): bool
    {
        return $t >= $this->notBefore && $t <= $this->notAfter;
    }

    /** Byte-exact name match plus a SHA-256/384/512 RSA/ECDSA signature by the parent key. */
    public function issuedBy(self $parent): bool
    {
        if ($this->issuer !== $parent->subject) {
            return false;
        }
        $a = Sig::bound($this->sigAlg);
        return $a !== null && Sig::verifyRaw($parent->key, $a[0], $a[1], $this->tbs, $this->signature);
    }

    /** DER certificate, or the first CERTIFICATE block of a PEM document. */
    public static function parseAuto(string $raw): self
    {
        if (str_contains($raw, '-----BEGIN')) {
            $blocks = Der::pemBlocks($raw, 'CERTIFICATE');
            if ($blocks === []) {
                throw Der::fail('no CERTIFICATE PEM block');
            }
            return self::parse($blocks[0]);
        }
        return self::parse($raw);
    }

    /** AIA caIssuers payload: PEM bundle, DER certificate, or PKCS#7 certs-only SignedData. @return list<Cert> */
    public static function parseBundle(string $raw): array
    {
        if (str_contains($raw, '-----BEGIN CERTIFICATE-----')) {
            return array_map([self::class, 'parse'], Der::pemBlocks($raw, 'CERTIFICATE'));
        }
        try {
            return [self::parse($raw)];
        } catch (VerificationException $certErr) {
            try {
                $sd = SignedData::parse($raw);
            } catch (VerificationException) {
                throw $certErr;
            }
            return array_map([self::class, 'parse'], $sd->certificates);
        }
    }
}
