# TimeStampResp, CMS SignedData / SignerInfo and TSTInfo parsing (RFC 3161, RFC 5652).

class TimeStampResp {
    hidden static [int[]] $FailInfoBitNumbers = @(0, 2, 5, 14, 15, 16, 17, 25)
    hidden static [string[]] $FailInfoBitNames = @('badAlg', 'badRequest', 'badDataFormat', 'timeNotAvailable', 'unacceptedPolicy',
        'unacceptedExtension', 'addInfoNotAvailable', 'systemFailure')

    [long] $Status
    [System.Collections.Generic.List[string]] $StatusText = [System.Collections.Generic.List[string]]::new()
    [System.Collections.Generic.List[string]] $FailInfo = [System.Collections.Generic.List[string]]::new()
    [byte[]] $Token

    static [string] StatusName([long]$s) {
        switch ($s) {
            0 { return 'granted' }
            1 { return 'grantedWithMods' }
            2 { return 'rejection' }
            3 { return 'waiting' }
            4 { return 'revocationWarning' }
            5 { return 'revocationNotification' }
        }
        return "status($s)"
    }

    static [TimeStampResp] Parse([byte[]]$b) {
        $kids = [Der]::ReadOne($b, 'TimeStampResp').Seq('TimeStampResp')
        if ($kids.Count -lt 1 -or $kids.Count -gt 2) { throw [Der]::Fail('TimeStampResp: unexpected number of fields') }
        $si = $kids[0].Seq('PKIStatusInfo')
        if ($si.Count -lt 1) { throw [Der]::Fail('PKIStatusInfo: malformed') }
        $r = [TimeStampResp]::new()
        $r.Status = [Der]::ToLong($si[0].Int('PKIStatusInfo.status'))
        for ($i = 1; $i -lt $si.Count; $i++) {
            $n = $si[$i]
            if ($n.IsUniv([Node]::TSequence)) {
                foreach ($s in $n.Children('PKIFreeText')) { $r.StatusText.Add([System.Text.Encoding]::UTF8.GetString($s.Body)) }
            } elseif ($n.IsUniv([Node]::TBitString) -and -not $n.Constructed -and $n.Body.Length -gt 0) {
                $payload = [Der]::Slice($n.Body, 1, $n.Body.Length - 1)
                for ($k = 0; $k -lt [TimeStampResp]::FailInfoBitNumbers.Length; $k++) {
                    if ([Der]::BitAt($payload, [TimeStampResp]::FailInfoBitNumbers[$k])) { $r.FailInfo.Add([TimeStampResp]::FailInfoBitNames[$k]) }
                }
            } else {
                throw [Der]::Fail('PKIStatusInfo: unexpected field')
            }
        }
        if ($kids.Count -eq 2) {
            if (-not $kids[1].IsUniv([Node]::TSequence)) { throw [Der]::Fail('timeStampToken: unexpected ASN.1 element') }
            $r.Token = $kids[1].Full
        }
        return $r
    }
}

class CmsAttr {
    [string] $Type
    [System.Collections.Generic.List[Node]] $Values
    CmsAttr([string]$t, [System.Collections.Generic.List[Node]]$v) { $this.Type = $t; $this.Values = $v }
}

class SignerInfo {
    [byte[]] $SidIssuer
    [object] $SidSerial
    [byte[]] $SidSki
    [string] $DigestAlg = ''
    # signedAttrs re-tagged as SET (0x31), otherwise the exact received bytes.
    [byte[]] $SignedAttrs
    [System.Collections.Generic.List[CmsAttr]] $Attrs = [System.Collections.Generic.List[CmsAttr]]::new()
    [string] $SigAlg = ''
    [byte[]] $Signature = [byte[]]::new(0)

    static [SignerInfo] Parse([Node]$v) {
        $kids = $v.Seq('SignerInfo')
        $i = 0
        $si = [SignerInfo]::new()
        if ($i -ge $kids.Count) { throw [Der]::Fail('SignerInfo: missing fields') }
        [void]$kids[$i++].Int('SignerInfo.version')
        if ($i -ge $kids.Count) { throw [Der]::Fail('SignerInfo: missing fields') }
        $sid = $kids[$i++]
        if ($sid.IsUniv([Node]::TSequence) -and $sid.Constructed) {
            $s = $sid.Children('IssuerAndSerialNumber')
            if ($s.Count -ne 2 -or -not $s[0].IsUniv([Node]::TSequence)) { throw [Der]::Fail('IssuerAndSerialNumber: malformed') }
            $si.SidIssuer = $s[0].Full
            $si.SidSerial = [Der]::ToBig($s[1].Int('IssuerAndSerialNumber.serialNumber'))
        } elseif ($sid.IsCtx(0) -and -not $sid.Constructed) {
            $si.SidSki = $sid.Body
        } else {
            throw [Der]::Fail('Unsupported SignerIdentifier type')
        }
        if ($i -ge $kids.Count) { throw [Der]::Fail('SignerInfo: missing fields') }
        $si.DigestAlg = $kids[$i++].AlgOid('SignerInfo.digestAlgorithm')
        if ($i -lt $kids.Count -and $kids[$i].IsCtx(0)) {
            $sa = $kids[$i++]
            if (-not $sa.Constructed) { throw [Der]::Fail('SignerInfo.signedAttrs: expected constructed [0]') }
            $set = [byte[]]$sa.Full.Clone()
            $set[0] = 0x31
            $si.SignedAttrs = $set
            foreach ($a in $sa.Children('signedAttrs')) {
                $ak = $a.Seq('Attribute')
                if ($ak.Count -ne 2) { throw [Der]::Fail('Attribute: malformed') }
                $si.Attrs.Add([CmsAttr]::new($ak[0].Oid('Attribute.type'), $ak[1].Set('Attribute.values')))
            }
        }
        if ($i -ge $kids.Count) { throw [Der]::Fail('SignerInfo: missing signatureAlgorithm') }
        $si.SigAlg = $kids[$i++].AlgOid('SignerInfo.signatureAlgorithm')
        if ($i -ge $kids.Count) { throw [Der]::Fail('SignerInfo: missing signature') }
        $si.Signature = $kids[$i++].Octets('SignerInfo.signature')
        if ($i -lt $kids.Count -and $kids[$i].IsCtx(1)) { $i++ }
        if ($i -ne $kids.Count) { throw [Der]::Fail('SignerInfo: unexpected trailing fields') }
        return $si
    }
}

class SignedData {
    [string] $EContentType = ''
    [byte[]] $EContent
    [System.Collections.Generic.List[byte[]]] $Certificates = [System.Collections.Generic.List[byte[]]]::new()
    [System.Collections.Generic.List[Node]] $SignerInfos = [System.Collections.Generic.List[Node]]::new()

    static [SignedData] Parse([byte[]]$der) {
        $ck = [Der]::ReadOne($der, 'ContentInfo').Seq('ContentInfo')
        if ($ck.Count -ne 2) { throw [Der]::Fail('ContentInfo: unexpected number of fields') }
        $ct = $ck[0].Oid('ContentInfo.contentType')
        if ($ct -cne [Oid]::SignedData) { throw [Der]::Fail("Token content is not CMS SignedData ($ct)") }
        if (-not $ck[1].IsCtx(0) -or -not $ck[1].Constructed) { throw [Der]::Fail('ContentInfo.content: expected [0]') }
        $wrapped = $ck[1].Children('ContentInfo.content')
        if ($wrapped.Count -ne 1) { throw [Der]::Fail('ContentInfo.content: malformed') }
        $kids = $wrapped[0].Seq('SignedData')
        if ($kids.Count -lt 4) { throw [Der]::Fail('SignedData: missing fields') }
        [void]$kids[0].Int('SignedData.version')
        [void]$kids[1].Set('SignedData.digestAlgorithms')
        $encap = $kids[2].Seq('EncapsulatedContentInfo')
        if ($encap.Count -lt 1 -or $encap.Count -gt 2) { throw [Der]::Fail('EncapsulatedContentInfo: malformed') }
        $sd = [SignedData]::new()
        $sd.EContentType = $encap[0].Oid('eContentType')
        if ($encap.Count -eq 2) {
            if (-not $encap[1].IsCtx(0) -or -not $encap[1].Constructed) { throw [Der]::Fail('eContent: expected [0]') }
            $inner = $encap[1].Children('eContent')
            if ($inner.Count -ne 1) { throw [Der]::Fail('eContent: malformed') }
            $sd.EContent = $inner[0].Octets('eContent')
        }
        $i = 3
        if ($i -lt $kids.Count -and $kids[$i].IsCtx(0)) {
            if (-not $kids[$i].Constructed) { throw [Der]::Fail('SignedData.certificates: expected constructed [0]') }
            foreach ($c in $kids[$i].Children('SignedData.certificates')) {
                if ($c.IsUniv([Node]::TSequence) -and $c.Constructed) { $sd.Certificates.Add($c.Full) }
            }
            $i++
        }
        if ($i -lt $kids.Count -and $kids[$i].IsCtx(1)) { $i++ }
        if ($i -ne $kids.Count - 1) { throw [Der]::Fail('SignedData: unexpected trailing fields') }
        $sd.SignerInfos = $kids[$i].Set('SignedData.signerInfos')
        return $sd
    }
}

class Accuracy {
    [long] $Seconds
    [long] $Millis
    [long] $Micros

    static [string] Format([Accuracy]$a) {
        if ($null -eq $a) { return 'unspecified' }
        $parts = [System.Collections.Generic.List[string]]::new()
        if ($a.Seconds -gt 0) { $parts.Add("$($a.Seconds)s") }
        if ($a.Millis -gt 0) { $parts.Add("$($a.Millis)ms") }
        if ($a.Micros -gt 0) { $parts.Add("$($a.Micros)us") }
        if ($parts.Count -eq 0) { return 'unspecified' }
        return [string]::Join(' ', $parts)
    }
}

class TstInfo {
    [long] $Version
    [string] $Policy = ''
    [string] $ImprintAlg = ''
    [byte[]] $HashedMessage = [byte[]]::new(0)
    [System.Numerics.BigInteger] $Serial
    [DateTime] $GenTime
    [Accuracy] $Accuracy
    [object] $Nonce

    static [TstInfo] Parse([byte[]]$der) {
        $kids = [Der]::ReadOne($der, 'TSTInfo').Seq('TSTInfo')
        if ($kids.Count -lt 5) { throw [Der]::Fail('TSTInfo: missing mandatory fields') }
        $mi = $kids[2].Seq('TSTInfo.messageImprint')
        if ($mi.Count -ne 2) { throw [Der]::Fail('TSTInfo.messageImprint: malformed') }
        $t = [TstInfo]::new()
        $t.Version = [Der]::ToLong($kids[0].Int('TSTInfo.version'))
        $t.Policy = $kids[1].Oid('TSTInfo.policy')
        $t.ImprintAlg = $mi[0].AlgOid('messageImprint.hashAlgorithm')
        $t.HashedMessage = $mi[1].Octets('messageImprint.hashedMessage')
        $t.Serial = [Der]::ToBig($kids[3].Int('TSTInfo.serialNumber'))
        $t.GenTime = [Der]::ParseGenTime($kids[4])
        $stage = 0
        for ($j = 5; $j -lt $kids.Count; $j++) {
            $n = $kids[$j]
            $s = 0
            if ($n.IsUniv([Node]::TSequence) -and $n.Constructed) {
                $s = 1
                $acc = [Accuracy]::new()
                foreach ($p in $n.Children('TSTInfo.accuracy')) {
                    if ($p.Body.Length -eq 0) { throw [Der]::Fail('accuracy: empty INTEGER') }
                    $x = [Der]::ToLong($p.Body)
                    if ($p.IsUniv([Node]::TInteger)) { $acc.Seconds = $x }
                    elseif ($p.IsCtx(0) -and -not $p.Constructed) { $acc.Millis = $x }
                    elseif ($p.IsCtx(1) -and -not $p.Constructed) { $acc.Micros = $x }
                    else { throw [Der]::Fail('TSTInfo.accuracy: unexpected field') }
                }
                $t.Accuracy = $acc
            } elseif ($n.IsUniv([Node]::TBoolean)) {
                $s = 2
            } elseif ($n.IsUniv([Node]::TInteger)) {
                $s = 3
                $t.Nonce = [Der]::ToBig($n.Int('TSTInfo.nonce'))
            } elseif ($n.IsCtx(0)) {
                $s = 4
            } elseif ($n.IsCtx(1)) {
                $s = 5
            } else {
                throw [Der]::Fail('TSTInfo: unexpected optional field')
            }
            if ($s -le $stage) { throw [Der]::Fail('TSTInfo: duplicated or out-of-order optional field') }
            $stage = $s
        }
        return $t
    }
}
