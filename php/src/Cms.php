<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use DateTimeImmutable;

/** @internal */
final class TimeStampResp
{
    private const FAIL_INFO_BITS = [
        0 => 'badAlg', 2 => 'badRequest', 5 => 'badDataFormat', 14 => 'timeNotAvailable', 15 => 'unacceptedPolicy',
        16 => 'unacceptedExtension', 17 => 'addInfoNotAvailable', 25 => 'systemFailure',
    ];
    private const STATUS_NAMES = [
        0 => 'granted', 1 => 'grantedWithMods', 2 => 'rejection', 3 => 'waiting', 4 => 'revocationWarning', 5 => 'revocationNotification',
    ];

    public int $status = 0;
    /** @var list<string> */
    public array $statusText = [];
    /** @var list<string> */
    public array $failInfo = [];
    public ?string $token = null;

    public static function statusName(int $s): string
    {
        return self::STATUS_NAMES[$s] ?? "status({$s})";
    }

    public static function parse(string $b): self
    {
        $kids = Der::readOne($b, 'TimeStampResp')->seq('TimeStampResp');
        if (count($kids) < 1 || count($kids) > 2) {
            throw Der::fail('TimeStampResp: unexpected number of fields');
        }
        $si = $kids[0]->seq('PKIStatusInfo');
        if ($si === []) {
            throw Der::fail('PKIStatusInfo: malformed');
        }
        $r = new self();
        $r->status = Der::toLong($si[0]->int('PKIStatusInfo.status'));
        foreach (array_slice($si, 1) as $n) {
            if ($n->isUniv(Node::SEQUENCE)) {
                foreach ($n->children('PKIFreeText') as $s) {
                    $r->statusText[] = $s->body;
                }
            } elseif ($n->isUniv(Node::BIT_STRING) && !$n->constructed && $n->body !== '') {
                $payload = substr($n->body, 1);
                foreach (self::FAIL_INFO_BITS as $bit => $name) {
                    if (Der::bitAt($payload, $bit)) {
                        $r->failInfo[] = $name;
                    }
                }
            } else {
                throw Der::fail('PKIStatusInfo: unexpected field');
            }
        }
        if (count($kids) === 2) {
            if (!$kids[1]->isUniv(Node::SEQUENCE)) {
                throw Der::fail('timeStampToken: unexpected ASN.1 element');
            }
            $r->token = $kids[1]->full;
        }
        return $r;
    }
}

/** @internal */
final class SignerInfo
{
    public ?string $sidIssuer = null;
    public ?string $sidSerial = null;
    public ?string $sidSki = null;
    public string $digestAlg = '';
    /** signedAttrs re-tagged as SET (0x31), otherwise the exact received bytes. */
    public ?string $signedAttrs = null;
    /** @var list<array{type:string, values:list<Node>}> */
    public array $attrs = [];
    public string $sigAlg = '';
    public string $signature = '';

    public static function parse(Node $v): self
    {
        $kids = $v->seq('SignerInfo');
        $i = 0;
        $next = static function (string $err) use ($kids, &$i): Node {
            if ($i >= count($kids)) {
                throw Der::fail($err);
            }
            return $kids[$i++];
        };
        $si = new self();
        $next('SignerInfo: missing fields')->int('SignerInfo.version');
        $sid = $next('SignerInfo: missing fields');
        if ($sid->isUniv(Node::SEQUENCE) && $sid->constructed) {
            $s = $sid->children('IssuerAndSerialNumber');
            if (count($s) !== 2 || !$s[0]->isUniv(Node::SEQUENCE)) {
                throw Der::fail('IssuerAndSerialNumber: malformed');
            }
            $si->sidIssuer = $s[0]->full;
            $si->sidSerial = $s[1]->int('IssuerAndSerialNumber.serialNumber');
        } elseif ($sid->isCtx(0) && !$sid->constructed) {
            $si->sidSki = $sid->body;
        } else {
            throw Der::fail('Unsupported SignerIdentifier type');
        }
        $si->digestAlg = $next('SignerInfo: missing fields')->algOid('SignerInfo.digestAlgorithm');
        if ($i < count($kids) && $kids[$i]->isCtx(0)) {
            $sa = $kids[$i++];
            if (!$sa->constructed) {
                throw Der::fail('SignerInfo.signedAttrs: expected constructed [0]');
            }
            $set = $sa->full;
            $set[0] = "\x31";
            $si->signedAttrs = $set;
            foreach ($sa->children('signedAttrs') as $a) {
                $ak = $a->seq('Attribute');
                if (count($ak) !== 2) {
                    throw Der::fail('Attribute: malformed');
                }
                $si->attrs[] = ['type' => $ak[0]->oid('Attribute.type'), 'values' => $ak[1]->set('Attribute.values')];
            }
        }
        $si->sigAlg = $next('SignerInfo: missing signatureAlgorithm')->algOid('SignerInfo.signatureAlgorithm');
        $si->signature = $next('SignerInfo: missing signature')->octets('SignerInfo.signature');
        if ($i < count($kids) && $kids[$i]->isCtx(1)) {
            $i++;
        }
        if ($i !== count($kids)) {
            throw Der::fail('SignerInfo: unexpected trailing fields');
        }
        return $si;
    }
}

/** @internal */
final class SignedData
{
    public string $eContentType = '';
    public ?string $eContent = null;
    /** @var list<string> */
    public array $certificates = [];
    /** @var list<Node> */
    public array $signerInfos = [];

    public static function parse(string $der): self
    {
        $ck = Der::readOne($der, 'ContentInfo')->seq('ContentInfo');
        if (count($ck) !== 2) {
            throw Der::fail('ContentInfo: unexpected number of fields');
        }
        $ct = $ck[0]->oid('ContentInfo.contentType');
        if ($ct !== Oid::SIGNED_DATA) {
            throw Der::fail("Token content is not CMS SignedData ({$ct})");
        }
        if (!$ck[1]->isCtx(0) || !$ck[1]->constructed) {
            throw Der::fail('ContentInfo.content: expected [0]');
        }
        $wrapped = $ck[1]->children('ContentInfo.content');
        if (count($wrapped) !== 1) {
            throw Der::fail('ContentInfo.content: malformed');
        }
        $kids = $wrapped[0]->seq('SignedData');
        if (count($kids) < 4) {
            throw Der::fail('SignedData: missing fields');
        }
        $kids[0]->int('SignedData.version');
        $kids[1]->set('SignedData.digestAlgorithms');
        $encap = $kids[2]->seq('EncapsulatedContentInfo');
        if (count($encap) < 1 || count($encap) > 2) {
            throw Der::fail('EncapsulatedContentInfo: malformed');
        }
        $sd = new self();
        $sd->eContentType = $encap[0]->oid('eContentType');
        if (count($encap) === 2) {
            if (!$encap[1]->isCtx(0) || !$encap[1]->constructed) {
                throw Der::fail('eContent: expected [0]');
            }
            $inner = $encap[1]->children('eContent');
            if (count($inner) !== 1) {
                throw Der::fail('eContent: malformed');
            }
            $sd->eContent = $inner[0]->octets('eContent');
        }
        $i = 3;
        if ($i < count($kids) && $kids[$i]->isCtx(0)) {
            if (!$kids[$i]->constructed) {
                throw Der::fail('SignedData.certificates: expected constructed [0]');
            }
            foreach ($kids[$i]->children('SignedData.certificates') as $c) {
                if ($c->isUniv(Node::SEQUENCE) && $c->constructed) {
                    $sd->certificates[] = $c->full;
                }
            }
            $i++;
        }
        if ($i < count($kids) && $kids[$i]->isCtx(1)) {
            $i++;
        }
        if ($i !== count($kids) - 1) {
            throw Der::fail('SignedData: unexpected trailing fields');
        }
        $sd->signerInfos = $kids[$i]->set('SignedData.signerInfos');
        return $sd;
    }
}

/** @internal */
final class TstInfo
{
    public int $version = 0;
    public string $policy = '';
    public string $imprintAlg = '';
    public string $hashedMessage = '';
    public string $serial = '';
    public DateTimeImmutable $genTime;
    /** @var array{0:int,1:int,2:int}|null seconds, millis, micros */
    public ?array $accuracy = null;
    public ?string $nonce = null;

    public static function formatAccuracy(?array $a): string
    {
        if ($a === null) {
            return 'unspecified';
        }
        $parts = [];
        if ($a[0] > 0) {
            $parts[] = "{$a[0]}s";
        }
        if ($a[1] > 0) {
            $parts[] = "{$a[1]}ms";
        }
        if ($a[2] > 0) {
            $parts[] = "{$a[2]}us";
        }
        return $parts === [] ? 'unspecified' : implode(' ', $parts);
    }

    public static function parse(string $der): self
    {
        $kids = Der::readOne($der, 'TSTInfo')->seq('TSTInfo');
        if (count($kids) < 5) {
            throw Der::fail('TSTInfo: missing mandatory fields');
        }
        $mi = $kids[2]->seq('TSTInfo.messageImprint');
        if (count($mi) !== 2) {
            throw Der::fail('TSTInfo.messageImprint: malformed');
        }
        $t = new self();
        $t->version = Der::toLong($kids[0]->int('TSTInfo.version'));
        $t->policy = $kids[1]->oid('TSTInfo.policy');
        $t->imprintAlg = $mi[0]->algOid('messageImprint.hashAlgorithm');
        $t->hashedMessage = $mi[1]->octets('messageImprint.hashedMessage');
        $t->serial = $kids[3]->int('TSTInfo.serialNumber');
        $t->genTime = Der::parseGenTime($kids[4]);
        $stage = 0;
        foreach (array_slice($kids, 5) as $n) {
            if ($n->isUniv(Node::SEQUENCE) && $n->constructed) {
                $s = 1;
                $acc = [0, 0, 0];
                foreach ($n->children('TSTInfo.accuracy') as $p) {
                    if ($p->body === '') {
                        throw Der::fail('accuracy: empty INTEGER');
                    }
                    $x = Der::toLong($p->body);
                    if ($p->isUniv(Node::INTEGER)) {
                        $acc[0] = $x;
                    } elseif ($p->isCtx(0) && !$p->constructed) {
                        $acc[1] = $x;
                    } elseif ($p->isCtx(1) && !$p->constructed) {
                        $acc[2] = $x;
                    } else {
                        throw Der::fail('TSTInfo.accuracy: unexpected field');
                    }
                }
                $t->accuracy = $acc;
            } elseif ($n->isUniv(Node::BOOLEAN)) {
                $s = 2;
            } elseif ($n->isUniv(Node::INTEGER)) {
                $s = 3;
                $t->nonce = $n->int('TSTInfo.nonce');
            } elseif ($n->isCtx(0)) {
                $s = 4;
            } elseif ($n->isCtx(1)) {
                $s = 5;
            } else {
                throw Der::fail('TSTInfo: unexpected optional field');
            }
            if ($s <= $stage) {
                throw Der::fail('TSTInfo: duplicated or out-of-order optional field');
            }
            $stage = $s;
        }
        return $t;
    }
}
