# Local verifier: the 7 mandatory checks (docs/sdk-contract.md §7 – §9, docs/token-validation.md).

class ParsedToken {
    [byte[]] $TokenDer
    [byte[]] $TstDer
    [SignerInfo] $Si
    [TstInfo] $Tst
    [System.Collections.Generic.List[Cert]] $Certs
}

class TokenChecks {
    # Structure step: strict DER, TimeStampResp unwrapping, SignedData/TSTInfo shape, canonical genTime.
    static [ParsedToken] ParseToken([byte[]]$raw) {
        [Der]::AssertStrict($raw)
        $top = [Der]::ReadOne($raw, 'Token')
        if (-not $top.IsUniv([Node]::TSequence) -or -not $top.Constructed) { throw [Der]::Fail('Token is not a DER SEQUENCE') }
        $tokenDer = $raw
        $kids = $top.Children('Token')
        if ($kids.Count -gt 0 -and $kids[0].IsUniv([Node]::TSequence)) {
            $resp = [TimeStampResp]::Parse($raw)
            if ($resp.Status -ne 0 -and $resp.Status -ne 1) {
                throw [Der]::Fail("TimeStampResp status is not granted ($([TimeStampResp]::StatusName($resp.Status)))")
            }
            if ($null -eq $resp.Token) { throw [Der]::Fail('TimeStampResp contains no timeStampToken') }
            $tokenDer = $resp.Token
        }
        $sd = [SignedData]::Parse($tokenDer)
        if ($sd.EContentType -cne [Oid]::TstInfo) { throw [Der]::Fail("encapContentInfo is not id-ct-TSTInfo ($($sd.EContentType))") }
        if ($null -eq $sd.EContent) { throw [Der]::Fail('encapContentInfo has no eContent') }
        [Der]::AssertStrict($sd.EContent)
        $tst = [TstInfo]::Parse($sd.EContent)
        if ($tst.Version -ne 1) { throw [Der]::Fail("TSTInfo.version must be v1, got $($tst.Version)") }
        if ($sd.SignerInfos.Count -ne 1) { throw [Der]::Fail("Expected 1 SignerInfo, got $($sd.SignerInfos.Count)") }
        $si = [SignerInfo]::Parse($sd.SignerInfos[0])
        if ($null -ne $si.SignedAttrs) { [Der]::AssertStrict($si.SignedAttrs) }
        $certs = [System.Collections.Generic.List[Cert]]::new()
        foreach ($c in $sd.Certificates) {
            try {
                $certs.Add([Cert]::Parse($c))
            } catch [VerificationException] {
                throw [Der]::Fail("Malformed embedded certificate: $($_.Exception.Message)")
            }
        }
        $pt = [ParsedToken]::new()
        $pt.TokenDer = $tokenDer
        $pt.TstDer = $sd.EContent
        $pt.Si = $si
        $pt.Tst = $tst
        $pt.Certs = $certs
        return $pt
    }

    static [Cert] FindSigner([ParsedToken]$pt) {
        if ($pt.Certs.Count -eq 0) { throw [Der]::Fail('SignedData contains no embedded certificates') }
        $si = $pt.Si
        if ($null -ne $si.SidSerial) {
            foreach ($c in $pt.Certs) {
                if ($c.Serial -eq $si.SidSerial -and [Der]::BytesEq($c.Issuer, $si.SidIssuer)) { return $c }
            }
            throw [Der]::Fail("TSU signer certificate (serial=$([Der]::IntHex($si.SidSerial))) not found in token")
        }
        foreach ($c in $pt.Certs) {
            if ($null -ne $c.Ski -and $c.Ski.Length -gt 0 -and [Der]::BytesEq($c.Ski, $si.SidSki)) { return $c }
        }
        throw [Der]::Fail('TSU signer certificate matching SKI not found in token')
    }

    hidden static [void] CheckSignerKey([PubKey]$key, [string]$family) {
        if ($key.Family -ceq 'rsa') {
            if ($family -cne 'rsa') { throw [Der]::Fail('signatureAlgorithm requires an EC key but the signer key is not EC') }
            if ($key.RsaBits -lt [FidelirConfig]::MinRsaBits -or $key.RsaBits -gt [FidelirConfig]::MaxRsaBits) {
                throw [Der]::Fail("RSA key size $($key.RsaBits) outside $([FidelirConfig]::MinRsaBits)-$([FidelirConfig]::MaxRsaBits)")
            }
            return
        }
        if ($key.Family -ceq 'ec') {
            if ($family -cne 'ec') { throw [Der]::Fail('signatureAlgorithm requires an RSA key but the signer key is not RSA') }
            if (-not [Sig]::IsAllowedCurve($key.Curve)) { throw [Der]::Fail("Unsupported EC curve $($key.Curve)") }
            return
        }
        throw [Der]::Fail("Unsupported signer public key type $($key.Description)")
    }

    hidden static [bool] IssuerSerialMatches([System.Collections.Generic.List[Node]]$isr, [Cert]$signer) {
        if ($isr.Count -ne 2) { return $false }
        try {
            $gns = $isr[0].Seq('IssuerSerial.issuer')
            if ($gns.Count -ne 1 -or -not $gns[0].IsCtx(4) -or -not $gns[0].Constructed) { return $false }
            $name = $gns[0].Explicit('directoryName')
            return [Der]::BytesEq($name.Full, $signer.Issuer) -and [Der]::ToBig($isr[1].Int('IssuerSerial.serialNumber')) -eq $signer.Serial
        } catch [VerificationException] {
            return $false
        }
    }

    hidden static [void] VerifyEss([Node]$value, [Cert]$signer, [System.Collections.Generic.List[Cert]]$certs) {
        $scv2 = $null
        try { $scv2 = $value.Seq('SigningCertificateV2') } catch [VerificationException] { throw [Der]::Fail('Malformed SigningCertificateV2') }
        if ($scv2.Count -eq 0) { throw [Der]::Fail('Malformed SigningCertificateV2') }
        $entries = $null
        try { $entries = $scv2[0].Seq('SigningCertificateV2.certs') } catch [VerificationException] {
            throw [Der]::Fail("Malformed SigningCertificateV2: $($_.Exception.Message)")
        }
        if ($entries.Count -eq 0) { throw [Der]::Fail('SigningCertificateV2 contains no ESSCertIDv2 entries') }
        for ($idx = 0; $idx -lt $entries.Count; $idx++) {
            $ess = $null
            try { $ess = $entries[$idx].Seq('ESSCertIDv2') } catch [VerificationException] { throw [Der]::Fail('Malformed ESSCertIDv2 entry') }
            if ($ess.Count -eq 0) { throw [Der]::Fail('Malformed ESSCertIDv2 entry') }
            $k = 0
            $h = [HashSpec]::ByName('sha256')
            if ($ess[0].IsUniv([Node]::TSequence)) {
                $alg = $ess[0].AlgOid('ESSCertIDv2.hashAlgorithm')
                $h = [HashSpec]::ByOid($alg)
                if ($null -eq $h) { throw [Der]::Fail("Disallowed ESSCertIDv2 hash algorithm OID: $alg") }
                $k++
            }
            if ($k -ge $ess.Count) { throw [Der]::Fail('Malformed ESSCertIDv2 entry') }
            $certHash = $ess[$k++].Octets('ESSCertIDv2.certHash')
            if ($certHash.Length -ne $h.Size) { throw [Der]::Fail('ESSCertIDv2 certHash length does not match its hash algorithm') }
            $issuerSerial = $null
            if ($k -lt $ess.Count) { $issuerSerial = $ess[$k++].Seq('ESSCertIDv2.issuerSerial') }
            if ($k -ne $ess.Count) { throw [Der]::Fail('Malformed ESSCertIDv2 entry') }
            if ($idx -eq 0) {
                if (-not [Der]::BytesEq($h.Digest($signer.Raw), $certHash)) { throw [Der]::Fail('ESSCertIDv2 certificate hash does not match TSU certificate') }
                if ($null -ne $issuerSerial -and -not [TokenChecks]::IssuerSerialMatches($issuerSerial, $signer)) {
                    throw [Der]::Fail('ESSCertIDv2 issuerSerial does not match TSU certificate')
                }
                continue
            }
            $matched = $false
            foreach ($c in $certs) { if ([Der]::BytesEq($h.Digest($c.Raw), $certHash)) { $matched = $true; break } }
            if (-not $matched) { throw [Der]::Fail('ESSCertIDv2 entry does not match any embedded certificate') }
        }
    }

    hidden static [Node] PickAttr([SignerInfo]$si, [string]$o, [string]$label) {
        $found = [System.Collections.Generic.List[CmsAttr]]::new()
        foreach ($a in $si.Attrs) { if ($a.Type -ceq $o) { $found.Add($a) } }
        if ($found.Count -ne 1 -or $found[0].Values.Count -ne 1) {
            throw [Der]::Fail("CMS signedAttrs must contain exactly one single-valued $label attribute")
        }
        return $found[0].Values[0]
    }

    static [void] VerifyCmsSignature([ParsedToken]$pt, [Cert]$signer) {
        $si = $pt.Si
        $h = [HashSpec]::ByOid($si.DigestAlg)
        if ($null -eq $h) { throw [Der]::Fail("Disallowed CMS digest algorithm OID: $($si.DigestAlg)") }
        $alg = [Sig]::ByOid($si.SigAlg)
        if ($null -eq $alg) { throw [Der]::Fail("Disallowed CMS signature algorithm OID: $($si.SigAlg)") }
        if ($null -ne $alg.Hash -and $alg.Hash.Name -cne $h.Name) { throw [Der]::Fail("CMS digestAlgorithm ($($h.Name)) mismatches signatureAlgorithm") }
        [TokenChecks]::CheckSignerKey($signer.Key, $alg.Family)
        if ($null -eq $si.SignedAttrs -or $si.Attrs.Count -eq 0) { throw [Der]::Fail('CMS SignerInfo missing required signedAttrs') }
        $ct = [TokenChecks]::PickAttr($si, [Oid]::ContentType, 'content-type')
        $md = [TokenChecks]::PickAttr($si, [Oid]::MessageDigest, 'message-digest')
        $scv2 = [TokenChecks]::PickAttr($si, [Oid]::SigningCertV2, 'SigningCertificateV2')
        $ctOid = $null
        try { $ctOid = $ct.Oid('content-type') } catch [VerificationException] { $ctOid = $null }
        if ($ctOid -cne [Oid]::TstInfo) { throw [Der]::Fail('Signed content-type attribute is not id-ct-TSTInfo') }
        if (-not [Der]::BytesEq($md.Octets('message-digest'), $h.Digest($pt.TstDer))) { throw [Der]::Fail('CMS message-digest does not match TSTInfo DER') }
        [TokenChecks]::VerifyEss($scv2, $signer, $pt.Certs)
        if (-not [Sig]::VerifyRaw($signer.Key, $alg.Family, $h, $si.SignedAttrs, $si.Signature)) {
            throw [Der]::Fail('Cryptographic signature verification failed')
        }
    }
}

# Depth-first chain building with bounded AIA caIssuers fetching.
class ChainCtx {
    [Cert] $Root
    [object] $RootPathLen
    [DateTime] $GenTime
    [bool] $AllowAia
    [Net] $Net
    [System.Collections.Generic.List[string]] $Warnings
    [System.Collections.Generic.List[Cert]] $Pool = [System.Collections.Generic.List[Cert]]::new()
    [System.Collections.Generic.HashSet[string]] $Known = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [System.Collections.Generic.HashSet[string]] $Fetched = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [int] $Budget = [FidelirConfig]::MaxAiaFetches
    [object] $TransportError

    [bool] FetchAia([Cert]$cur) {
        $added = $false
        foreach ($url in $cur.AiaCaIssuers) {
            if (-not $this.Fetched.Add($url)) { continue }
            $raw = $null
            try {
                $check = [FidelirVerifier]::PolicySkip($this.Net, 'AIA caIssuers', $url, $this.Warnings)
                if ([bool]$check[0]) { continue }
                if ($this.Budget -le 0) { break }
                $this.Budget--
                $raw = $this.Net.GetPinned($url, [FidelirConfig]::MaxHttpBytes, $check[1])
            } catch [TransportException] {
                $this.TransportError = $_.Exception.Message
                continue
            }
            $bundle = $null
            try {
                $bundle = [Cert]::ParseBundle($raw)
            } catch {
                $e = [Der]::Unwrap($_.Exception)
                if ($e -isnot [VerificationException] -and $e -isnot [System.FormatException]) { throw }
                $this.Warnings.Add("Ignored unusable AIA caIssuers response (${url}): $($e.Message)")
                continue
            }
            $fresh = $false
            foreach ($c in $bundle) {
                if ($this.Known.Add([Der]::Hex($c.Raw))) {
                    $this.Pool.Add($c)
                    $fresh = $true
                }
            }
            if ($fresh) {
                $this.Warnings.Add("Fetched missing intermediate CA via AIA caIssuers (${url})")
                $added = $true
            }
        }
        return $added
    }

    hidden [bool] Acceptable([Cert]$child, [Cert]$cand, [int]$caBelow) {
        if (-not $child.IssuedBy($cand)) { return $false }
        if (-not $cand.IsCa() -or ($null -ne $cand.BcPathLen -and $caBelow -gt $cand.BcPathLen)) { return $false }
        if ($cand.HasKu([Cert]::KuKeyCertSign) -eq $false) { return $false }
        return $cand.ValidAt($this.GenTime)
    }

    [System.Collections.Generic.List[Cert]] Dfs([Cert]$cur, [System.Collections.Generic.List[Cert]]$chain) {
        $intermediates = $chain.Count - 1
        if ($cur.IssuedBy($this.Root) -and ($null -eq $this.RootPathLen -or $intermediates -le $this.RootPathLen)) {
            $done = [System.Collections.Generic.List[Cert]]::new($chain)
            $done.Add($this.Root)
            return $done
        }
        if ($intermediates -ge [FidelirConfig]::MaxChainIntermediates) { return $null }
        $tried = [System.Collections.Generic.HashSet[object]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
        while ($true) {
            foreach ($cand in $this.Pool.ToArray()) {
                if ($tried.Contains($cand) -or $chain.Contains($cand) -or -not [Der]::BytesEq($cand.Subject, $cur.Issuer)) { continue }
                [void]$tried.Add($cand)
                if (-not $this.Acceptable($cur, $cand, $intermediates)) { continue }
                $next = [System.Collections.Generic.List[Cert]]::new($chain)
                $next.Add($cand)
                $found = $this.Dfs($cand, $next)
                if ($null -ne $found) { return $found }
            }
            if (-not $this.AllowAia -or -not $this.FetchAia($cur)) { return $null }
        }
        return $null
    }
}

class FidelirVerifyOptions {
    [byte[]] $Token
    [byte[]] $Data
    [System.IO.Stream] $Stream
    [byte[]] $Digest
    [object] $Nonce
    [object] $PolicyOid
    [byte[]] $Ca
    [object] $OcspUrl
    [object] $CrlUrl
    [byte[]] $OfflineCrl
    [bool] $Offline
    [bool] $AllowHttp
    [bool] $AllowPrivateNetwork
    [object] $TimeoutSec
    [scriptblock] $Transport
}

class FidelirVerifier {
    hidden static [string[]] $CheckSteps = @('structure', 'cmsSignature', 'messageImprint', 'policyAndNonce', 'tsuProfile', 'certChain', 'revocation')

    # @(skip flag, [System.Net.IPAddress[]] validated addresses to dial)
    static [object[]] PolicySkip([Net]$net, [string]$kind, [string]$url, [System.Collections.Generic.List[string]]$warnings) {
        $check = [object[]]$net.PolicyCheck($url)
        $reason = $check[0]
        if ($null -ne $reason) {
            $warnings.Add("Skipped $kind URL ${url}: $reason")
            return @($true, @())
        }
        return @($false, $check[1])
    }

    # Step 5: TSU profile.
    hidden static [void] CheckTsuProfile([Cert]$tsu, [DateTime]$genTime) {
        if ($tsu.IsCa()) { throw [Der]::Fail('TSU certificate has BasicConstraints CA=TRUE') }
        if ($tsu.HasKu([Cert]::KuDigitalSignature) -eq $false -and $tsu.HasKu([Cert]::KuContentCommitment) -eq $false) {
            throw [Der]::Fail('TSU KeyUsage lacks digitalSignature/contentCommitment')
        }
        $eku = $tsu.GetExt([Oid]::ExtEku)
        if ($null -eq $eku) { throw [Der]::Fail('TSU certificate missing ExtendedKeyUsage') }
        if (-not $eku.Critical) { throw [Der]::Fail('TSU ExtendedKeyUsage is not marked critical') }
        if ($null -eq $tsu.Eku -or $tsu.Eku.Count -ne 1 -or $tsu.Eku[0] -cne [Oid]::EkuTimeStamping) {
            throw [Der]::Fail('TSU ExtendedKeyUsage must contain ONLY id-kp-timeStamping')
        }
        if (-not $tsu.ValidAt($genTime)) {
            throw [Der]::Fail("genTime $([Der]::FmtMillis($genTime)) outside TSU validity [$([Der]::FmtSeconds($tsu.NotBefore)), $([Der]::FmtSeconds($tsu.NotAfter))]")
        }
    }

    # Step 6: returns @(issuer, chain length).
    hidden static [object[]] VerifyChain([Cert]$tsu, [System.Collections.Generic.List[Cert]]$embedded, [Cert]$root, [DateTime]$genTime,
        [bool]$allowAia, [Net]$net, [System.Collections.Generic.List[string]]$warnings) {
        if (-not $root.HasBasicConstraints) { throw [Der]::Fail('Trust anchor missing BasicConstraints') }
        if (-not $root.BcCa) { throw [Der]::Fail('Trust anchor BasicConstraints CA is FALSE') }
        if ($root.HasKu([Cert]::KuKeyCertSign) -eq $false) { throw [Der]::Fail('Trust anchor KeyUsage missing keyCertSign') }
        if (-not $root.ValidAt($genTime)) { throw [Der]::Fail('genTime outside Root CA validity window') }
        if (-not $root.IssuedBy($root)) { throw [Der]::Fail('Root CA self-signature invalid') }
        $ctx = [ChainCtx]::new()
        $ctx.Root = $root
        $ctx.RootPathLen = $root.BcPathLen
        $ctx.GenTime = $genTime
        $ctx.AllowAia = $allowAia
        $ctx.Net = $net
        $ctx.Warnings = $warnings
        [void]$ctx.Known.Add([Der]::Hex($tsu.Raw))
        [void]$ctx.Known.Add([Der]::Hex($root.Raw))
        foreach ($c in $embedded) { if ($ctx.Known.Add([Der]::Hex($c.Raw))) { $ctx.Pool.Add($c) } }
        $start = [System.Collections.Generic.List[Cert]]::new()
        $start.Add($tsu)
        $chain = $ctx.Dfs($tsu, $start)
        if ($null -eq $chain) {
            if ($null -ne $ctx.TransportError) {
                throw [TransportException]::new("Cannot build X.509 chain: AIA caIssuers fetch failed: $($ctx.TransportError)")
            }
            throw [Der]::Fail('Cannot build verified X.509 chain from TSU certificate to trust anchor')
        }
        return @($chain[1], $chain.Count)
    }

    # Step 7a: OCSP (RFC 6960).
    hidden static [string] OcspStatusName([long]$s) {
        switch ($s) {
            1 { return 'MALFORMED_REQUEST' }
            2 { return 'INTERNAL_ERROR' }
            3 { return 'TRY_LATER' }
            5 { return 'SIG_REQUIRED' }
            6 { return 'UNAUTHORIZED' }
        }
        return "status($s)"
    }

    hidden static [bool] MatchesResponderId([Cert]$c, [Node]$rid) {
        if ($rid.Class -ne 2) { return $false }
        try {
            $inner = $rid.Explicit('ResponderID')
            if ($rid.Tag -eq 1) { return [Der]::BytesEq($inner.Full, $c.Subject) }
            if ($rid.Tag -eq 2) { return [Der]::BytesEq([System.Security.Cryptography.SHA1]::HashData($c.SpkiBits), $inner.Octets('KeyHash')) }
            return $false
        } catch [VerificationException] {
            return $false
        }
    }

    hidden static [Cert] ResolveOcspSigner([Node]$rid, [System.Collections.Generic.List[Node]]$embedded, [Cert]$issuer, [DateTime]$now) {
        if ([FidelirVerifier]::MatchesResponderId($issuer, $rid)) { return $issuer }
        foreach ($raw in $embedded) {
            $cand = $null
            try { $cand = [Cert]::Parse($raw.Full) } catch [VerificationException] { continue }
            if (-not [FidelirVerifier]::MatchesResponderId($cand, $rid)) { continue }
            if (-not $cand.IssuedBy($issuer)) { throw [Der]::Fail('OCSP responder certificate is not issued by the TSU issuer') }
            if (-not $cand.ValidAt($now)) { throw [Der]::Fail('OCSP responder certificate expired or not yet valid') }
            if ($cand.HasKu([Cert]::KuDigitalSignature) -eq $false) { throw [Der]::Fail('OCSP responder certificate missing digitalSignature KeyUsage') }
            if ($null -eq $cand.Eku) { throw [Der]::Fail('OCSP responder certificate missing ExtendedKeyUsage') }
            if (-not $cand.Eku.Contains([Oid]::EkuOcspSigning)) { throw [Der]::Fail('OCSP responder certificate missing id-kp-OCSPSigning EKU') }
            if ($null -eq $cand.GetExt([Oid]::OcspNoCheck)) { throw [Der]::Fail('OCSP responder certificate missing id-pkix-ocsp-nocheck extension') }
            return $cand
        }
        throw [Der]::Fail('No valid OCSP responder certificate matching ResponderID')
    }

    hidden static [FidelirRevocation] CheckOcsp([Cert]$tsu, [Cert]$issuer, [string]$url, [Net]$net, [object]$pinned) {
        $nameHash = [System.Security.Cryptography.SHA1]::HashData($issuer.Subject)
        $keyHash = [System.Security.Cryptography.SHA1]::HashData($issuer.SpkiBits)
        $certId = [Der]::Seq([byte[][]]@(
                [Der]::Seq([byte[][]]@([Der]::EncodeOid([Oid]::Sha1), [byte[]](0x05, 0x00))),
                [Der]::Tlv(0x04, [byte[][]](, $nameHash)),
                [Der]::Tlv(0x04, [byte[][]](, $keyHash)),
                [Der]::UInt($tsu.Serial)))
        $req = [Der]::Seq([byte[][]](, [Der]::Seq([byte[][]](, [Der]::Seq([byte[][]](, [Der]::Seq([byte[][]](, $certId))))))))
        $body = $net.Fetch('POST', $url, [FidelirConfig]::MaxHttpBytes, $req, 'application/ocsp-request', $pinned)

        $resp = $null
        try { $resp = [Der]::ReadOne($body, 'OCSPResponse').Seq('OCSPResponse') } catch [VerificationException] {
            throw [Der]::Fail("Malformed OCSPResponse DER: $($_.Exception.Message)")
        }
        if ($resp.Count -eq 0 -or -not $resp[0].IsUniv([Node]::TEnumerated)) { throw [Der]::Fail('Malformed OCSPResponse DER: missing responseStatus') }
        [long]$status = if ($resp[0].Body.Length -eq 1) { $resp[0].Body[0] } else { -1 }
        if ($status -ne 0) { throw [Der]::Fail("OCSP responder returned non-successful status: $([FidelirVerifier]::OcspStatusName($status))") }
        if ($resp.Count -lt 2 -or -not $resp[1].IsCtx(0)) { throw [Der]::Fail('Malformed OCSPResponse DER: missing responseBytes') }
        $rb = $resp[1].Explicit('responseBytes').Seq('ResponseBytes')
        if ($rb.Count -ne 2) { throw [Der]::Fail('Malformed OCSPResponse DER: malformed responseBytes') }
        $rtype = $rb[0].Oid('responseType')
        if ($rtype -cne [Oid]::OcspBasic) { throw [Der]::Fail("Unsupported OCSP responseType $rtype") }
        $basic = $null
        try { $basic = [Der]::ReadOne($rb[1].Octets('response'), 'BasicOCSPResponse').Seq('BasicOCSPResponse') } catch [VerificationException] {
            throw [Der]::Fail("Malformed BasicOCSPResponse: $($_.Exception.Message)")
        }
        if ($basic.Count -lt 3) { throw [Der]::Fail('Malformed BasicOCSPResponse: missing fields') }
        $tbs = $basic[0]
        $sigAlg = $basic[1].AlgOid('BasicOCSPResponse.signatureAlgorithm')
        $sig = $basic[2].Bits('BasicOCSPResponse.signature')
        $certs = if ($basic.Count -gt 3 -and $basic[3].IsCtx(0)) { $basic[3].Explicit('certs').Seq('certs') } else { [System.Collections.Generic.List[Node]]::new() }
        $rd = $null
        try { $rd = $tbs.Seq('ResponseData') } catch [VerificationException] {
            throw [Der]::Fail("Malformed OCSP ResponseData: $($_.Exception.Message)")
        }
        $i = if ($rd.Count -gt 0 -and $rd[0].IsCtx(0)) { 1 } else { 0 }
        if ($rd.Count -lt $i + 3) { throw [Der]::Fail('Malformed OCSP ResponseData: missing fields') }
        $rid = $rd[$i]
        [void][Der]::ParseTime($rd[$i + 1], 'producedAt')
        $responses = $rd[$i + 2].Seq('responses')

        $now = [DateTime]::UtcNow
        $signer = [FidelirVerifier]::ResolveOcspSigner($rid, $certs, $issuer, $now)
        $a = [Sig]::Bound($sigAlg)
        if ($null -eq $a) { throw [Der]::Fail("Disallowed OCSP signature hash algorithm: $sigAlg") }
        if (-not [Sig]::VerifyRaw($signer.Key, $a.Family, $a.Hash, $tbs.Full, $sig)) { throw [Der]::Fail('Cryptographic signature verification failed') }
        if ($responses.Count -ne 1) { throw [Der]::Fail("OCSP response must contain exactly one SingleResponse, got $($responses.Count)") }
        $sr = $responses[0].Seq('SingleResponse')
        if ($sr.Count -lt 3) { throw [Der]::Fail('Malformed SingleResponse') }
        $cid = $sr[0].Seq('CertID')
        $cidOk = $false
        try {
            $cidOk = $cid.Count -eq 4 -and $cid[0].AlgOid('CertID.hashAlgorithm') -ceq [Oid]::Sha1 -and
                [Der]::BytesEq($cid[1].Octets('issuerNameHash'), $nameHash) -and
                [Der]::BytesEq($cid[2].Octets('issuerKeyHash'), $keyHash) -and
                [Der]::ToBig($cid[3].Int('serialNumber')) -eq $tsu.Serial
        } catch [VerificationException] {
            $cidOk = $false
        }
        if (-not $cidOk) { throw [Der]::Fail('OCSP response CertID does not match TSU certificate and issuer') }
        $certStatus = $sr[1]
        $thisUpdate = [Der]::ParseTime($sr[2], 'thisUpdate')
        $nextUpdate = $null
        for ($j = 3; $j -lt $sr.Count; $j++) {
            if ($sr[$j].IsCtx(0)) { $nextUpdate = [Der]::ParseTime($sr[$j].Explicit('nextUpdate'), 'nextUpdate') }
        }
        if ($thisUpdate -gt $now + [FidelirConfig]::ClockSkew) { throw [Der]::Fail('OCSP thisUpdate missing or in the future') }
        if ($null -eq $nextUpdate) { throw [Der]::Fail('OCSP response missing mandatory nextUpdate') }
        if ($now - [FidelirConfig]::ClockSkew -gt $nextUpdate) { throw [Der]::Fail("OCSP response expired at $([Der]::FmtSeconds($nextUpdate))") }
        if ($certStatus.Class -ne 2 -or $certStatus.Tag -gt 2) { throw [Der]::Fail('Unrecognized OCSP certStatus') }
        if ($certStatus.Tag -eq 1) {
            $at = ''
            try { $at = [Der]::FmtSeconds([Der]::ParseTime($certStatus.Children('RevokedInfo')[0], 'revocationTime')) } catch { $at = '' }
            throw [Der]::Fail("TSU certificate is REVOKED via OCSP (at $at)")
        }
        if ($certStatus.Tag -eq 2) { throw [Der]::Fail('OCSP responder returned UNKNOWN status for TSU certificate') }
        $rev = [FidelirRevocation]::new()
        $rev.method = 'ocsp'
        $rev.status = 'good'
        $rev.source = $url
        $rev.thisUpdate = [Der]::FmtSeconds($thisUpdate)
        $rev.nextUpdate = [Der]::FmtSeconds($nextUpdate)
        $rev.fallbackUsed = $false
        return $rev
    }

    # Step 7b: CRL.
    hidden static [void] CheckIdp([byte[]]$value) {
        foreach ($f in [Der]::ReadOne($value, 'IssuingDistributionPoint').Seq('IssuingDistributionPoint')) {
            $restricts = $true
            switch ($f.Tag) {
                0 { $restricts = $true }
                1 { $restricts = $false }
                { $_ -in 2, 4, 5 } { $restricts = $f.Body.Length -gt 0 -and $f.Body[0] -ne 0 }
                3 {
                    $restricts = $false
                    for ($k = 1; $k -lt $f.Body.Length; $k++) { if ($f.Body[$k] -ne 0) { $restricts = $true } }
                }
            }
            if ($f.Class -ne 2 -or $restricts) {
                throw [Der]::Fail('CRL IssuingDistributionPoint restricts scope (partitioned/indirect/CA-only/reason-subset)')
            }
        }
    }

    hidden static [FidelirRevocation] CheckCrl([Cert]$tsu, [Cert]$issuer, [byte[]]$raw, [string]$source, [bool]$fallback) {
        $der = $raw
        $sigAlg = $null
        $sig = $null
        $issuerDer = $null
        $tbsNode = $null
        $thisUpdate = $null
        $nextUpdate = $null
        $revokedSerials = [System.Collections.Generic.List[System.Numerics.BigInteger]]::new()
        $revokedAt = [System.Collections.Generic.List[DateTime]]::new()
        $extOids = [System.Collections.Generic.List[string]]::new()
        $extValues = [System.Collections.Generic.List[byte[]]]::new()
        try {
            if ([Der]::Contains($raw, '-----BEGIN X509 CRL-----')) {
                $blocks = [Der]::PemBlocks($raw, 'X509 CRL')
                if ($blocks.Count -eq 0) { throw [Der]::Fail("Malformed CRL (${source}): no PEM block") }
                $der = $blocks[0]
            }
            $top = [Der]::ReadOne($der, 'CertificateList').Seq('CertificateList')
            if ($top.Count -ne 3) { throw [Der]::Fail('unexpected number of fields') }
            $tbsNode = $top[0]
            $sigAlg = $top[1].AlgOid('CertificateList.signatureAlgorithm')
            $sig = $top[2].Bits('CertificateList.signature')
            $tbs = $tbsNode.Seq('TBSCertList')
            $i = if ($tbs.Count -gt 0 -and $tbs[0].IsUniv([Node]::TInteger)) { 1 } else { 0 }
            if ($tbs.Count -lt $i + 3) { throw [Der]::Fail('TBSCertList: missing fields') }
            [void]$tbs[$i].AlgOid('TBSCertList.signature')
            [void]$tbs[$i + 1].Seq('TBSCertList.issuer')
            $issuerDer = $tbs[$i + 1].Full
            $thisUpdate = [Der]::ParseTime($tbs[$i + 2], 'thisUpdate')
            for ($j = $i + 3; $j -lt $tbs.Count; $j++) {
                $n = $tbs[$j]
                if ($n.IsUniv([Node]::TUtcTime) -or $n.IsUniv([Node]::TGeneralizedTime)) {
                    $nextUpdate = [Der]::ParseTime($n, 'nextUpdate')
                } elseif ($n.IsUniv([Node]::TSequence)) {
                    foreach ($rc in $n.Children('revokedCertificates')) {
                        $k = $rc.Seq('RevokedCertificate')
                        if ($k.Count -lt 2) { throw [Der]::Fail('RevokedCertificate: malformed') }
                        $revokedSerials.Add([Der]::ToBig($k[0].Int('userCertificate')))
                        $revokedAt.Add([Der]::ParseTime($k[1], 'revocationDate'))
                    }
                } elseif ($n.IsCtx(0)) {
                    foreach ($e in $n.Explicit('crlExtensions').Seq('Extensions')) {
                        $f = $e.Seq('Extension')
                        if ($f.Count -lt 2) { throw [Der]::Fail('Extension: malformed') }
                        $extOids.Add($f[0].Oid('Extension.extnID'))
                        $extValues.Add($f[$f.Count - 1].Octets('extnValue'))
                    }
                } else {
                    throw [Der]::Fail('TBSCertList: unexpected field')
                }
            }
        } catch {
            $e = [Der]::Unwrap($_.Exception)
            if ($e -isnot [VerificationException] -and $e -isnot [System.FormatException]) { throw }
            if ($e.Message.StartsWith('Malformed CRL', [StringComparison]::Ordinal)) { throw $e }
            throw [Der]::Fail("Malformed CRL (${source}): $($e.Message)")
        }

        if (-not [Der]::BytesEq($issuerDer, $issuer.Subject)) { throw [Der]::Fail('CRL issuer does not match TSU issuer subject') }
        if ($issuer.HasKu([Cert]::KuCrlSign) -eq $false) { throw [Der]::Fail('TSU issuer certificate missing cRLSign KeyUsage') }
        $a = [Sig]::Bound($sigAlg)
        if ($null -eq $a) { throw [Der]::Fail("Disallowed CRL signature hash algorithm: $sigAlg") }
        if (-not [Sig]::VerifyRaw($issuer.Key, $a.Family, $a.Hash, $tbsNode.Full, $sig)) { throw [Der]::Fail('CRL signature is NOT valid under issuer CA') }
        if ($extOids -ccontains [Oid]::ExtDeltaCrl) { throw [Der]::Fail('Delta CRL is not accepted as a full revocation list') }
        for ($k = 0; $k -lt $extOids.Count; $k++) { if ($extOids[$k] -ceq [Oid]::ExtIdp) { [FidelirVerifier]::CheckIdp($extValues[$k]) } }
        $now = [DateTime]::UtcNow
        if ($thisUpdate -gt $now + [FidelirConfig]::ClockSkew) { throw [Der]::Fail('CRL thisUpdate is in the future') }
        if ($null -eq $nextUpdate) { throw [Der]::Fail('CRL missing mandatory nextUpdate') }
        if ($now - [FidelirConfig]::ClockSkew -gt $nextUpdate) { throw [Der]::Fail("CRL expired at $([Der]::FmtSeconds($nextUpdate))") }
        for ($k = 0; $k -lt $revokedSerials.Count; $k++) {
            if ($revokedSerials[$k] -eq $tsu.Serial) { throw [Der]::Fail("TSU certificate is REVOKED in CRL (at $([Der]::FmtSeconds($revokedAt[$k])))") }
        }
        $rev = [FidelirRevocation]::new()
        $rev.method = 'crl'
        $rev.status = 'good'
        $rev.source = $source
        $rev.thisUpdate = [Der]::FmtSeconds($thisUpdate)
        $rev.nextUpdate = [Der]::FmtSeconds($nextUpdate)
        $rev.fallbackUsed = $fallback
        return $rev
    }

    # override → first certificate-embedded URL (subject to network policy) → default.
    # @($url, [System.Net.IPAddress[]] validated addresses (empty when not policy-validated))
    hidden static [object[]] SelectUrl([Net]$net, [object]$over, [System.Collections.Generic.List[string]]$embedded, [string]$kind, [string]$def,
        [System.Collections.Generic.List[string]]$warnings) {
        if (-not [string]::IsNullOrEmpty($over)) { return @([string]$over, @()) }
        if ($embedded.Count -gt 0) {
            $check = [FidelirVerifier]::PolicySkip($net, $kind, $embedded[0], $warnings)
            if (-not [bool]$check[0]) { return @($embedded[0], $check[1]) }
        }
        return @($def, @())
    }

    # Returns the timeout in seconds, or throws ArgumentException.
    static [double] NormalizeTimeout([object]$t) {
        if ($null -eq $t) { return [FidelirConfig]::DefaultTimeoutSec }
        $v = [double]$t
        if ([double]::IsNaN($v) -or $v -le 0 -or $v -gt [FidelirConfig]::MaxTimeoutSec) {
            throw [System.ArgumentException]::new("timeout must be positive and at most $([FidelirConfig]::MaxTimeoutSec)s")
        }
        return $v
    }

    static [int] InputCount([object]$a, [object]$b, [object]$c) {
        $n = 0
        if ($null -ne $a) { $n++ }
        if ($null -ne $b) { $n++ }
        if ($null -ne $c) { $n++ }
        return $n
    }

    hidden static [FidelirVerifyResult] Reject([FidelirVerifyResult]$res, [int]$exit, [string]$category, [string]$step, [string]$msg) {
        $res.valid = $false
        $res.exitCode = $exit
        if ([FidelirVerifier]::CheckSteps -ccontains $step) { $res.checks[$step] = [FidelirCheck]::new($false, $msg) }
        $res.error = [FidelirError]::new($category, $step, $msg)
        return $res
    }

    static [FidelirVerifyResult] Verify([FidelirVerifyOptions]$o) {
        $res = [FidelirVerifyResult]::new()
        if ($null -eq $o.Token) { return [FidelirVerifier]::Reject($res, 1, 'usage', 'input', 'token is required') }
        if ([FidelirVerifier]::InputCount($o.Data, $o.Stream, $o.Digest) -ne 1) {
            return [FidelirVerifier]::Reject($res, 1, 'usage', 'input', 'Specify exactly one of data, stream, or digest')
        }
        $expectedNonce = $null
        if ($null -ne $o.Nonce) {
            $nonceStr = [string]$o.Nonce
            if ($nonceStr -cnotmatch '^(0[xX])?[0-9a-fA-F]{1,256}\z') {
                return [FidelirVerifier]::Reject($res, 1, 'usage', 'input', "Invalid nonce hex: '$nonceStr'")
            }
            $h = if ($nonceStr.StartsWith('0x', [StringComparison]::OrdinalIgnoreCase)) { $nonceStr.Substring(2) } else { $nonceStr }
            $expectedNonce = [System.Numerics.BigInteger]::Parse('0' + $h, [System.Globalization.NumberStyles]::AllowHexSpecifier, [System.Globalization.CultureInfo]::InvariantCulture)
        }
        foreach ($pair in @(@('ocspUrl', $o.OcspUrl), @('crlUrl', $o.CrlUrl))) {
            if ($null -ne $pair[1] -and -not [UrlUtil]::IsHttpUrl([string]$pair[1])) {
                return [FidelirVerifier]::Reject($res, 1, 'usage', 'input', "Invalid $($pair[0]): unsupported URL scheme")
            }
        }
        if ($o.Offline -and ($null -eq $o.Ca -or $null -eq $o.OfflineCrl)) {
            return [FidelirVerifier]::Reject($res, 1, 'usage', 'input', 'Offline mode requires ca and offlineCrl')
        }
        $timeout = 0.0
        try { $timeout = [FidelirVerifier]::NormalizeTimeout($o.TimeoutSec) } catch {
            return [FidelirVerifier]::Reject($res, 1, 'usage', 'input', [Der]::Msg($_.Exception))
        }
        $policy = if ($null -ne $o.PolicyOid) { [string]$o.PolicyOid } else { [FidelirConfig]::DefaultPolicyOid }
        $net = [Net]::new([bool]$o.AllowHttp, [bool]$o.AllowPrivateNetwork, $timeout, $o.Transport)

        $root = $null
        if ($null -ne $o.Ca) {
            try { $root = [Cert]::ParseAuto($o.Ca) } catch {
                $e = [Der]::Unwrap($_.Exception)
                if ($e -isnot [VerificationException] -and $e -isnot [System.FormatException]) { throw }
                return [FidelirVerifier]::Reject($res, 1, 'usage', 'trustAnchor', "Cannot parse Root CA certificate: $($e.Message)")
            }
        } else {
            $raw = $null
            try { $raw = $net.Get([FidelirConfig]::DefaultCaUrl, [FidelirConfig]::MaxHttpBytes) } catch [TransportException] {
                return [FidelirVerifier]::Reject($res, 1, 'transport', 'trustAnchor', "Cannot fetch Root CA: $($_.Exception.Message)")
            }
            try { $root = [Cert]::ParseAuto($raw) } catch {
                $e = [Der]::Unwrap($_.Exception)
                if ($e -isnot [VerificationException] -and $e -isnot [System.FormatException]) { throw }
                return [FidelirVerifier]::Reject($res, 2, 'verification', 'trustAnchor', "Cannot parse fetched Root CA certificate: $($e.Message)")
            }
            $got = [Der]::Hex([System.Security.Cryptography.SHA256]::HashData($root.Spki))
            $pin = [FidelirConfig]::DefaultRootSpkiPin
            if (-not [Der]::BytesEq([System.Text.Encoding]::ASCII.GetBytes($got), [System.Text.Encoding]::ASCII.GetBytes($pin))) {
                return [FidelirVerifier]::Reject($res, 2, 'verification', 'trustAnchor', "Auto-fetched Root CA SPKI pin mismatch: got=$got expected=$pin")
            }
        }

        $step = 'structure'
        try {
            $pt = [TokenChecks]::ParseToken($o.Token)
            $tst = $pt.Tst
            $res.serial = [Der]::IntHex($tst.Serial)
            $res.genTime = [Der]::FmtMillis($tst.GenTime)
            $res.checks['structure'] = [FidelirCheck]::new($true, 'valid CMS SignedData / TSTInfo')

            $step = 'cmsSignature'
            $signer = [TokenChecks]::FindSigner($pt)
            [TokenChecks]::VerifyCmsSignature($pt, $signer)
            $res.checks['cmsSignature'] = [FidelirCheck]::new($true, 'CMS signature & ESSCertIDv2 valid')

            $step = 'messageImprint'
            $hs = [HashSpec]::ByOid($tst.ImprintAlg)
            if ($null -eq $hs) { throw [Der]::Fail("Unsupported messageImprint hash OID: $($tst.ImprintAlg)") }
            $res.hashAlgorithm = $hs.Label
            $res.imprint = [Der]::Hex($tst.HashedMessage)
            $expected = $null
            try { $expected = $hs.HashInput($o.Data, $o.Stream, $o.Digest) } catch [InputReadException] {
                return [FidelirVerifier]::Reject($res, 1, 'io', 'messageImprint', $_.Exception.Message)
            }
            $expectedHex = [Der]::Hex($expected)
            if (-not [Der]::BytesEq($tst.HashedMessage, $expected)) {
                throw [Der]::Fail("messageImprint mismatch: token=$($res.imprint) input=$expectedHex")
            }
            $res.checks['messageImprint'] = [FidelirCheck]::new($true, "$($hs.Label) matches ($($expectedHex.Substring(0, 16))...)")

            $step = 'policyAndNonce'
            $res.policy = $tst.Policy
            if ($null -ne $tst.Nonce) { $res.nonce = [Der]::IntHex($tst.Nonce) }
            if ($tst.Policy -cne $policy) { throw [Der]::Fail("Policy OID mismatch: token=$($tst.Policy) expected=$policy") }
            $nonceNote = ''
            if ($null -ne $expectedNonce) {
                if ($null -eq $tst.Nonce -or $tst.Nonce -ne $expectedNonce) {
                    $tokNonce = if ($null -ne $tst.Nonce) { [Der]::IntHex($tst.Nonce) } else { 'none' }
                    throw [Der]::Fail("Nonce mismatch: expected=$([Der]::MagHex($expectedNonce)) token=$tokNonce")
                }
                $nonceNote = "nonce=$([Der]::MagHex($expectedNonce).PadLeft(16, '0'))"
            } elseif ($null -ne $tst.Nonce) {
                $nonceNote = 'nonce=present (unchecked)'
            } else {
                $nonceNote = 'nonce=none (unchecked)'
            }
            $res.checks['policyAndNonce'] = [FidelirCheck]::new($true, "policy=$($tst.Policy), $nonceNote")

            $step = 'tsuProfile'
            [FidelirVerifier]::CheckTsuProfile($signer, $tst.GenTime)
            $res.checks['tsuProfile'] = [FidelirCheck]::new($true, "CA:FALSE, critical-only timeStamping EKU, KeyUsage & validity at $($res.genTime)")

            $step = 'certChain'
            $allowAia = $null -eq $o.OfflineCrl -and -not $o.Offline
            $chainRes = [FidelirVerifier]::VerifyChain($signer, $pt.Certs, $root, $tst.GenTime, $allowAia, $net, $res.warnings)
            $issuer = [Cert]$chainRes[0]
            $chainLen = [int]$chainRes[1]
            $rootSubject = [Der]::Rfc4514($root.Subject)
            $res.chainLength = $chainLen
            $res.rootSubject = $rootSubject
            $res.checks['certChain'] = [FidelirCheck]::new($true, "$chainLen-cert chain verified against $rootSubject")

            $step = 'revocation'
            $rev = $null
            if ($null -ne $o.OfflineCrl) {
                $rev = [FidelirVerifier]::CheckCrl($signer, $issuer, $o.OfflineCrl, 'offline-memory', $false)
            } else {
                $sel = [FidelirVerifier]::SelectUrl($net, $o.OcspUrl, $signer.AiaOcsp, 'AIA OCSP', [FidelirConfig]::DefaultOcspUrl, $res.warnings)
                $target = [string]$sel[0]
                try {
                    $rev = [FidelirVerifier]::CheckOcsp($signer, $issuer, $target, $net, $sel[1])
                } catch [TransportException] {
                    $te = $_.Exception.Message
                    $sel2 = [FidelirVerifier]::SelectUrl($net, $o.CrlUrl, $signer.CrlDps, 'CRL distribution point', [FidelirConfig]::DefaultCrlUrl, $res.warnings)
                    $crlTarget = [string]$sel2[0]
                    $res.warnings.Add("OCSP transport unavailable ($te); fell back to CRL $crlTarget")
                    $crl = $net.GetPinned($crlTarget, [FidelirConfig]::MaxCrlHttpBytes, $sel2[1])
                    $rev = [FidelirVerifier]::CheckCrl($signer, $issuer, $crl, $crlTarget, $true)
                }
            }
            $res.revocation = $rev
            $detail = if ($rev.method -ceq 'ocsp') {
                "OCSP good (thisUpdate=$($rev.thisUpdate), nextUpdate=$($rev.nextUpdate))"
            } else {
                "CRL good ($($rev.source), nextUpdate=$($rev.nextUpdate))"
            }
            $res.checks['revocation'] = [FidelirCheck]::new($true, $detail)
            $res.valid = $true
            $res.exitCode = 0
            $res.error = $null
            return $res
        } catch [TransportException] {
            return [FidelirVerifier]::Reject($res, 1, 'transport', $step, $_.Exception.Message)
        } catch [VerificationException] {
            return [FidelirVerifier]::Reject($res, 2, 'verification', $step, $_.Exception.Message)
        } catch {
            $e = [Der]::Unwrap($_.Exception)
            if ($e -is [TransportException]) { return [FidelirVerifier]::Reject($res, 1, 'transport', $step, $e.Message) }
            if ($e -is [VerificationException]) { return [FidelirVerifier]::Reject($res, 2, 'verification', $step, $e.Message) }
            return [FidelirVerifier]::Reject($res, 2, 'verification', $step, "Internal error: $($e.GetType().FullName): $($e.Message)")
        }
    }
}

<#
.SYNOPSIS
    Verifies an RFC 3161 TimeStampToken entirely in memory across all 7 mandatory checks.
.DESCRIPTION
    Never touches the filesystem, never prints, and never throws for usage, transport or verification failures:
    inspect .valid, .exitCode and .error on the returned object. Supply exactly one of -Data, -Stream or -Digest.
    Without -Ca the Fidelir Root CA is fetched and SPKI-pinned.
.PARAMETER Token
    DER TimeStampToken or TimeStampResp.
.PARAMETER Stream
    Read to EOF; never disposed by the SDK.
.PARAMETER Nonce
    Expected nonce (hex, optional 0x prefix); an empty string is a usage error.
.PARAMETER OfflineCrl
    Check revocation against this CRL (DER/PEM); disables AIA fetching.
.PARAMETER Offline
    No network at all; requires -Ca and -OfflineCrl.
.PARAMETER TimeoutSec
    Per HTTP request (default 15, max 600).
.PARAMETER Transport
    Script block receiving a request object (Method, Url, Body, ContentType, MaxBytes, TimeoutSec) and returning the
    200 response body as [byte[]]; throw on any failure.
#>
function Test-FidelirTimestamp {
    [CmdletBinding()]
    param(
        [byte[]]$Token,
        [byte[]]$Data,
        [System.IO.Stream]$Stream,
        [byte[]]$Digest,
        [AllowEmptyString()][string]$Nonce,
        [string]$PolicyOid,
        [byte[]]$Ca,
        [AllowEmptyString()][string]$OcspUrl,
        [AllowEmptyString()][string]$CrlUrl,
        [byte[]]$OfflineCrl,
        [switch]$Offline,
        [switch]$AllowHttp,
        [switch]$AllowPrivateNetwork,
        [Nullable[double]]$TimeoutSec,
        [scriptblock]$Transport
    )
    $o = [FidelirVerifyOptions]::new()
    foreach ($k in $PSBoundParameters.Keys) {
        if ($k -in 'Offline', 'AllowHttp', 'AllowPrivateNetwork') { $o.$k = [bool]$PSBoundParameters[$k] }
        elseif ($null -ne $o.PSObject.Properties[$k]) { $o.$k = $PSBoundParameters[$k] }
    }
    return [FidelirVerifier]::Verify($o)
}
