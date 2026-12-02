# X.509 certificates, public keys and signature verification (RSA PKCS#1 v1.5 / ECDSA, SHA-256/384/512 only).

# Public key metadata; the key itself is imported per verification (no shared state).
class PubKey {
    [byte[]] $Spki
    [object] $Family
    [object] $Curve
    [int] $RsaBits
    [string] $Description

    PubKey([byte[]]$spki, [object]$family, [object]$curve, [int]$rsaBits, [string]$description) {
        $this.Spki = $spki; $this.Family = $family; $this.Curve = $curve; $this.RsaBits = $rsaBits; $this.Description = $description
    }
}

class SigAlg {
    [string] $Family
    [HashSpec] $Hash
    SigAlg([string]$f, [HashSpec]$h) { $this.Family = $f; $this.Hash = $h }
}

class Sig {
    hidden static [string[]] $Curves = @([Oid]::P256, [Oid]::P384, [Oid]::P521)

    static [bool] IsAllowedCurve([object]$curve) { return $null -ne $curve -and [Sig]::Curves -ccontains $curve }

    # (key family, bound hash or $null) of an allowed signature algorithm OID, or $null.
    static [SigAlg] ByOid([string]$o) {
        switch -CaseSensitive ($o) {
            ([Oid]::RsaEncryption) { return [SigAlg]::new('rsa', $null) }
            ([Oid]::RsaSha256) { return [SigAlg]::new('rsa', [HashSpec]::ByName('sha256')) }
            ([Oid]::RsaSha384) { return [SigAlg]::new('rsa', [HashSpec]::ByName('sha384')) }
            ([Oid]::RsaSha512) { return [SigAlg]::new('rsa', [HashSpec]::ByName('sha512')) }
            ([Oid]::EcdsaSha256) { return [SigAlg]::new('ec', [HashSpec]::ByName('sha256')) }
            ([Oid]::EcdsaSha384) { return [SigAlg]::new('ec', [HashSpec]::ByName('sha384')) }
            ([Oid]::EcdsaSha512) { return [SigAlg]::new('ec', [HashSpec]::ByName('sha512')) }
        }
        return $null
    }

    # Hash-bound SHA-256/384/512 RSA or ECDSA signature algorithm, or $null.
    static [SigAlg] Bound([string]$o) {
        $a = [Sig]::ByOid($o)
        if ($null -eq $a -or $null -eq $a.Hash) { return $null }
        return $a
    }

    static [bool] VerifyRaw([PubKey]$key, [string]$family, [HashSpec]$h, [byte[]]$data, [byte[]]$sig) {
        if ($key.Family -cne $family) { return $false }
        $digest = $h.Digest($data)
        $read = 0
        try {
            if ($family -ceq 'rsa') {
                $rsa = [System.Security.Cryptography.RSA]::Create()
                try {
                    $rsa.ImportSubjectPublicKeyInfo($key.Spki, [ref]$read)
                    return $rsa.VerifyHash($digest, $sig, $h.Algorithm, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                } finally {
                    $rsa.Dispose()
                }
            }
            if (-not [Sig]::IsAllowedCurve($key.Curve)) { return $false }
            $ec = [System.Security.Cryptography.ECDsa]::Create()
            try {
                $ec.ImportSubjectPublicKeyInfo($key.Spki, [ref]$read)
                return $ec.VerifyHash($digest, $sig, [System.Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
            } finally {
                $ec.Dispose()
            }
        } catch {
            return $false
        }
    }
}

class Ext {
    [string] $Oid
    [bool] $Critical
    [byte[]] $Value
    Ext([string]$o, [bool]$c, [byte[]]$v) { $this.Oid = $o; $this.Critical = $c; $this.Value = $v }
}

class Cert {
    static [int] $KuDigitalSignature = 0
    static [int] $KuContentCommitment = 1
    static [int] $KuKeyCertSign = 5
    static [int] $KuCrlSign = 6

    [byte[]] $Raw
    [byte[]] $Tbs
    [System.Numerics.BigInteger] $Serial
    [string] $SigAlg
    [byte[]] $Signature
    [byte[]] $Issuer
    [byte[]] $Subject
    [byte[]] $Spki
    [byte[]] $SpkiBits
    [PubKey] $Key
    [DateTime] $NotBefore
    [DateTime] $NotAfter
    [System.Collections.Generic.List[Ext]] $Exts = [System.Collections.Generic.List[Ext]]::new()
    [bool] $HasBasicConstraints
    [bool] $BcCa
    [object] $BcPathLen
    [byte[]] $KeyUsage
    [System.Collections.Generic.List[string]] $Eku
    [byte[]] $Ski
    [System.Collections.Generic.List[string]] $AiaOcsp = [System.Collections.Generic.List[string]]::new()
    [System.Collections.Generic.List[string]] $AiaCaIssuers = [System.Collections.Generic.List[string]]::new()
    [System.Collections.Generic.List[string]] $CrlDps = [System.Collections.Generic.List[string]]::new()

    hidden static [PubKey] ParseKey([System.Collections.Generic.List[Node]]$alg, [byte[]]$spki, [byte[]]$bits) {
        $o = $alg[0].Oid('SubjectPublicKeyInfo.algorithm')
        if ($o -ceq [Oid]::RsaEncryption) {
            $k = [Der]::ReadOne($bits, 'RSAPublicKey').Seq('RSAPublicKey')
            if ($k.Count -ne 2) { throw [Der]::Fail('RSAPublicKey: malformed') }
            $n = [Der]::ToBig($k[0].Int('RSAPublicKey.modulus'))
            [void]$k[1].Int('RSAPublicKey.publicExponent')
            $bitLen = if ($n.Sign -gt 0) { [int]$n.GetBitLength() } else { 0 }
            return [PubKey]::new($spki, 'rsa', $null, $bitLen, 'RSA')
        }
        if ($o -ceq [Oid]::EcPublicKey) {
            $curve = if ($alg.Count -gt 1) { $alg[1].Oid('ECParameters') } else { '' }
            if ([Sig]::IsAllowedCurve($curve)) {
                $ec = [System.Security.Cryptography.ECDsa]::Create()
                try {
                    $read = 0
                    $ec.ImportSubjectPublicKeyInfo($spki, [ref]$read)
                } catch {
                    throw [Der]::Fail("invalid EC public key for curve $curve")
                } finally {
                    $ec.Dispose()
                }
            }
            return [PubKey]::new($spki, 'ec', $curve, 0, $curve)
        }
        return [PubKey]::new($spki, $null, $null, 0, $o)
    }

    hidden static [void] AddUris([System.Collections.Generic.List[string]]$target, [System.Collections.Generic.List[Node]]$names, [int]$from) {
        for ($i = $from; $i -lt $names.Count; $i++) {
            $g = $names[$i]
            if ($g.IsCtx(6) -and -not $g.Constructed) { $target.Add([System.Text.Encoding]::Latin1.GetString($g.Body)) }
        }
    }

    static [Cert] Parse([byte[]]$der) {
        $top = [Der]::ReadOne($der, 'Certificate').Seq('Certificate')
        if ($top.Count -ne 3) { throw [Der]::Fail('Certificate: malformed') }
        $tbsKids = $top[0].Seq('TBSCertificate')
        $i = if ($tbsKids.Count -gt 0 -and $tbsKids[0].IsCtx(0)) { 1 } else { 0 }
        if ($tbsKids.Count -lt $i + 6) { throw [Der]::Fail('TBSCertificate: missing fields') }
        $validity = $tbsKids[$i + 3].Seq('Validity')
        if ($validity.Count -ne 2) { throw [Der]::Fail('Validity: malformed') }
        [void]$tbsKids[$i + 2].Seq('issuer')
        [void]$tbsKids[$i + 4].Seq('subject')
        $spkiKids = $tbsKids[$i + 5].Seq('SubjectPublicKeyInfo')
        if ($spkiKids.Count -ne 2) { throw [Der]::Fail('SubjectPublicKeyInfo: malformed') }
        $alg = $spkiKids[0].Seq('SubjectPublicKeyInfo.algorithm')
        if ($alg.Count -eq 0) { throw [Der]::Fail('SubjectPublicKeyInfo.algorithm: malformed') }
        $keyBits = $spkiKids[1].Bits('subjectPublicKey')
        $c = [Cert]::new()
        $c.Raw = [byte[]]$der.Clone()
        $c.Tbs = $top[0].Full
        $c.Serial = [Der]::ToBig($tbsKids[$i].Int('serialNumber'))
        $c.SigAlg = $top[1].AlgOid('Certificate.signatureAlgorithm')
        $c.Signature = $top[2].Bits('Certificate.signature')
        $c.Issuer = $tbsKids[$i + 2].Full
        $c.Subject = $tbsKids[$i + 4].Full
        $c.Spki = $tbsKids[$i + 5].Full
        $c.SpkiBits = $keyBits
        $c.Key = [Cert]::ParseKey($alg, $tbsKids[$i + 5].Full, $keyBits)
        $c.NotBefore = [Der]::ParseTime($validity[0], 'notBefore')
        $c.NotAfter = [Der]::ParseTime($validity[1], 'notAfter')
        for ($j = $i + 6; $j -lt $tbsKids.Count; $j++) {
            $n = $tbsKids[$j]
            if ($n.IsCtx(3)) {
                foreach ($e in $n.Explicit('extensions').Seq('Extensions')) {
                    $f = $e.Seq('Extension')
                    if ($f.Count -lt 2 -or $f.Count -gt 3) { throw [Der]::Fail('Extension: malformed') }
                    $extOid = $f[0].Oid('Extension.extnID')
                    $critical = $f.Count -eq 3 -and $f[1].Boolean('Extension.critical')
                    $value = $f[$f.Count - 1].Octets('Extension.extnValue')
                    if ($null -ne $c.GetExt($extOid)) { throw [Der]::Fail("certificate contains duplicate extension $extOid") }
                    $c.Exts.Add([Ext]::new($extOid, $critical, $value))
                }
            } elseif (-not $n.IsCtx(1) -and -not $n.IsCtx(2)) {
                throw [Der]::Fail('TBSCertificate: unexpected field')
            }
        }
        $c.DecodeExtensions()
        return $c
    }

    hidden [void] DecodeExtensions() {
        foreach ($e in $this.Exts) {
            $v = [Der]::ReadOne($e.Value, $e.Oid)
            if ($e.Oid -ceq [Oid]::ExtBasicConstraints) {
                $ca = $false
                $path = $null
                foreach ($n in $v.Seq('BasicConstraints')) {
                    if ($n.IsUniv([Node]::TBoolean)) {
                        $ca = $n.Boolean('BasicConstraints.cA')
                    } elseif ($n.IsUniv([Node]::TInteger)) {
                        $p = [Der]::ToBig($n.Body)
                        if ($p.Sign -lt 0 -or $p -gt [uint32]::MaxValue) { throw [Der]::Fail('BasicConstraints: invalid pathLenConstraint') }
                        $path = [long]$p
                    } else {
                        throw [Der]::Fail('BasicConstraints: malformed')
                    }
                }
                $this.HasBasicConstraints = $true
                $this.BcCa = $ca
                $this.BcPathLen = $path
            } elseif ($e.Oid -ceq [Oid]::ExtKeyUsage) {
                if (-not $v.IsUniv([Node]::TBitString) -or $v.Constructed -or $v.Body.Length -eq 0) { throw [Der]::Fail('KeyUsage: malformed') }
                $this.KeyUsage = [Der]::Slice($v.Body, 1, $v.Body.Length - 1)
            } elseif ($e.Oid -ceq [Oid]::ExtEku) {
                $list = [System.Collections.Generic.List[string]]::new()
                foreach ($n in $v.Seq('ExtendedKeyUsage')) { $list.Add($n.Oid('KeyPurposeId')) }
                $this.Eku = $list
            } elseif ($e.Oid -ceq [Oid]::ExtSki) {
                $this.Ski = $v.Octets('SubjectKeyIdentifier')
            } elseif ($e.Oid -ceq [Oid]::ExtAia) {
                foreach ($ad in $v.Seq('AuthorityInfoAccess')) {
                    $k = $ad.Seq('AccessDescription')
                    if ($k.Count -ne 2) { throw [Der]::Fail('AccessDescription: malformed') }
                    $method = $k[0].Oid('accessMethod')
                    if ($method -ceq [Oid]::AdOcsp) { [Cert]::AddUris($this.AiaOcsp, $k, 1) }
                    elseif ($method -ceq [Oid]::AdCaIssuers) { [Cert]::AddUris($this.AiaCaIssuers, $k, 1) }
                }
            } elseif ($e.Oid -ceq [Oid]::ExtCdp) {
                foreach ($dp in $v.Seq('CRLDistributionPoints')) {
                    foreach ($f in $dp.Seq('DistributionPoint')) {
                        if (-not $f.IsCtx(0)) { continue }
                        foreach ($name in $f.Children('distributionPoint')) {
                            if ($name.IsCtx(0)) { [Cert]::AddUris($this.CrlDps, $name.Children('fullName'), 0) }
                        }
                    }
                }
            }
        }
    }

    [Ext] GetExt([string]$o) {
        foreach ($e in $this.Exts) { if ($e.Oid -ceq $o) { return $e } }
        return $null
    }

    # $null when KeyUsage is absent.
    [object] HasKu([int]$bit) {
        if ($null -eq $this.KeyUsage) { return $null }
        return [Der]::BitAt($this.KeyUsage, $bit)
    }

    [bool] IsCa() { return $this.HasBasicConstraints -and $this.BcCa }

    [bool] ValidAt([DateTime]$t) { return $t -ge $this.NotBefore -and $t -le $this.NotAfter }

    # Byte-exact name match plus a SHA-256/384/512 RSA/ECDSA signature by the parent key.
    [bool] IssuedBy([Cert]$parent) {
        if (-not [Der]::BytesEq($this.Issuer, $parent.Subject)) { return $false }
        $a = [Sig]::Bound($this.SigAlg)
        if ($null -eq $a) { return $false }
        return [Sig]::VerifyRaw($parent.Key, $a.Family, $a.Hash, $this.Tbs, $this.Signature)
    }

    # DER certificate, or the first CERTIFICATE block of a PEM document.
    static [Cert] ParseAuto([byte[]]$raw) {
        if ([Der]::Contains($raw, '-----BEGIN')) {
            $blocks = [Der]::PemBlocks($raw, 'CERTIFICATE')
            if ($blocks.Count -eq 0) { throw [System.FormatException]::new('no CERTIFICATE PEM block') }
            return [Cert]::Parse($blocks[0])
        }
        return [Cert]::Parse($raw)
    }

    # AIA caIssuers payload: PEM bundle, DER certificate, or PKCS#7 certs-only SignedData.
    static [System.Collections.Generic.List[Cert]] ParseBundle([byte[]]$raw) {
        $out = [System.Collections.Generic.List[Cert]]::new()
        if ([Der]::Contains($raw, '-----BEGIN CERTIFICATE-----')) {
            foreach ($b in [Der]::PemBlocks($raw, 'CERTIFICATE')) { $out.Add([Cert]::Parse($b)) }
            return $out
        }
        try {
            $out.Add([Cert]::Parse($raw))
            return $out
        } catch [VerificationException] {
            $certErr = $_.Exception
            $sd = $null
            try {
                $sd = [SignedData]::Parse($raw)
            } catch [VerificationException] {
                throw $certErr
            }
            foreach ($c in $sd.Certificates) { $out.Add([Cert]::Parse($c)) }
            return $out
        }
    }
}
