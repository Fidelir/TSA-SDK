# RFC 3161 client: builds the TimeStampReq, posts it and validates the response (docs/sdk-contract.md §3).

class FidelirStampOptions {
    [byte[]] $Data
    [System.IO.Stream] $Stream
    [byte[]] $Digest
    [object] $HashAlg
    [object] $TsaUrl
    [object] $PolicyOid
    [object] $TimeoutSec
    [scriptblock] $Transport
}

class FidelirClient {
    hidden static [string] RejectionMessage([string]$status, [TimeStampResp]$r) {
        $fail = if ($r.FailInfo.Count -eq 0) { 'none' } else { [string]::Join(',', $r.FailInfo) }
        $text = if ($r.StatusText.Count -eq 0) { 'none' } else { [string]::Join('; ', $r.StatusText) }
        return "TSA rejected request: status=$status, failInfo=$fail, statusString=$text"
    }

    static [FidelirStampResult] Stamp([FidelirStampOptions]$o) {
        if ([FidelirVerifier]::InputCount($o.Data, $o.Stream, $o.Digest) -ne 1) {
            return [FidelirStampResult]::Failure(1, 'usage', 'input', 'Specify exactly one of data, stream, or digest', $null)
        }
        $alg = if ($null -ne $o.HashAlg) { [string]$o.HashAlg } else { 'sha256' }
        $h = [HashSpec]::ByName($alg)
        if ($null -eq $h) {
            return [FidelirStampResult]::Failure(1, 'usage', 'input', "Unsupported hash algorithm: $alg (use sha256, sha384, or sha512)", $null)
        }
        if ($null -ne $o.Digest -and $o.Digest.Length -ne $h.Size) {
            return [FidelirStampResult]::Failure(1, 'usage', 'input', "Digest length $($o.Digest.Length) does not match $($h.Label) ($($h.Size) bytes)", $null)
        }
        $tsaUrl = if ($null -ne $o.TsaUrl) { [string]$o.TsaUrl } else { [FidelirConfig]::DefaultTsaUrl }
        if (-not [UrlUtil]::IsHttpUrl($tsaUrl)) {
            return [FidelirStampResult]::Failure(1, 'usage', 'input', 'Invalid tsaUrl: unsupported URL scheme', $null)
        }
        $timeout = 0.0
        try { $timeout = [FidelirVerifier]::NormalizeTimeout($o.TimeoutSec) } catch {
            return [FidelirStampResult]::Failure(1, 'usage', 'input', [Der]::Msg($_.Exception), $null)
        }
        $policy = if ($null -ne $o.PolicyOid) { [string]$o.PolicyOid } else { [FidelirConfig]::DefaultPolicyOid }
        $policyDer = $null
        try { $policyDer = [Der]::EncodeOid($policy) } catch {
            return [FidelirStampResult]::Failure(1, 'usage', 'input', "Invalid request parameters (policy OID '$policy'?): $([Der]::Msg($_.Exception))", $null)
        }

        $digest = $null
        try { $digest = $h.HashInput($o.Data, $o.Stream, $o.Digest) } catch [InputReadException] {
            return [FidelirStampResult]::Failure(1, 'io', 'input', $_.Exception.Message, $null)
        }

        $rnd = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(8)
        $rnd[0] = [byte](($rnd[0] -band 0x7f) -bor 0x40)
        $nonce = [Der]::ToBig([byte[]](@([byte]0) + $rnd))
        $nonceHex = [Der]::Hex($rnd)

        $req = [Der]::Seq([byte[][]]@(
                [byte[]](0x02, 0x01, 0x01),
                [Der]::Seq([byte[][]]@([Der]::Seq([byte[][]]@([Der]::EncodeOid($h.OidValue), [byte[]](0x05, 0x00))), [Der]::Tlv(0x04, [byte[][]](, $digest)))),
                $policyDer,
                [Der]::UInt($nonce),
                [byte[]](0x01, 0x01, 0xff)))

        $net = [Net]::new($false, $false, $timeout, $o.Transport)
        $respDer = $null
        try { $respDer = $net.Fetch('POST', $tsaUrl, [FidelirConfig]::MaxHttpBytes, $req, 'application/timestamp-query') } catch [TransportException] {
            return [FidelirStampResult]::Failure(1, 'transport', 'http', "TSA HTTP request failed: $($_.Exception.Message)", $null)
        }

        try { [Der]::AssertStrict($respDer) } catch [VerificationException] {
            return [FidelirStampResult]::Failure(2, 'verification', 'response', "Invalid TSA response: $($_.Exception.Message)", $null)
        }
        $resp = $null
        try { $resp = [TimeStampResp]::Parse($respDer) } catch [VerificationException] {
            return [FidelirStampResult]::Failure(2, 'verification', 'response', "Malformed TimeStampResp: $($_.Exception.Message)", $null)
        }
        $status = [TimeStampResp]::StatusName($resp.Status)
        if ($resp.Status -ne 0 -and $resp.Status -ne 1) {
            return [FidelirStampResult]::Failure(2, 'verification', 'response', [FidelirClient]::RejectionMessage($status, $resp), $status)
        }

        try {
            $pt = [TokenChecks]::ParseToken($respDer)
            [TokenChecks]::VerifyCmsSignature($pt, [TokenChecks]::FindSigner($pt))
            $tst = $pt.Tst
            if ($null -eq $tst.Nonce -or $tst.Nonce -ne $nonce) {
                $got = if ($null -ne $tst.Nonce) { [Der]::IntHex($tst.Nonce) } else { 'none' }
                throw [Der]::Fail("Nonce mismatch: expected=$nonceHex got=$got")
            }
            if ($tst.Policy -cne $policy) { throw [Der]::Fail("Policy mismatch: expected=$policy got=$($tst.Policy)") }
            if ($tst.ImprintAlg -cne $h.OidValue -or -not [Der]::BytesEq($tst.HashedMessage, $digest)) {
                throw [Der]::Fail('messageImprint mismatch in TSA response')
            }
            $r = [FidelirStampResult]::new()
            $r.ok = $true
            $r.exitCode = 0
            $r.status = $status
            $r.policy = $tst.Policy
            $r.hashAlgorithm = $h.Label
            $r.imprint = [Der]::Hex($digest)
            $r.nonce = $nonceHex
            $r.serial = [Der]::IntHex($tst.Serial)
            $r.genTime = [Der]::FmtMillis($tst.GenTime)
            $r.accuracy = [Accuracy]::Format($tst.Accuracy)
            $r.tokenSize = $pt.TokenDer.Length
            $r.tokenDer = $pt.TokenDer
            return $r
        } catch [VerificationException] {
            return [FidelirStampResult]::Failure(2, 'verification', 'response', "Invalid TSA response: $($_.Exception.Message)", $status)
        } catch {
            $e = [Der]::Unwrap($_.Exception)
            if ($e -is [VerificationException]) {
                return [FidelirStampResult]::Failure(2, 'verification', 'response', "Invalid TSA response: $($e.Message)", $status)
            }
            return [FidelirStampResult]::Failure(2, 'verification', 'response', "Invalid TSA response: Internal error: $($e.GetType().FullName): $($e.Message)", $status)
        }
    }
}

<#
.SYNOPSIS
    Requests an RFC 3161 TimeStampToken from the Fidelir public TSA (or -TsaUrl).
.DESCRIPTION
    Never touches the filesystem, never prints, and never throws for usage, transport or verification failures:
    inspect .ok, .exitCode and .error. On success the DER token is in .tokenDer. Supply exactly one of
    -Data, -Stream or -Digest.
.PARAMETER Stream
    Read to EOF; never disposed by the SDK.
.PARAMETER Digest
    Precomputed digest; its length must match -HashAlg.
.PARAMETER HashAlg
    sha256 (default) | sha384 | sha512.
.PARAMETER TimeoutSec
    Per HTTP request (default 15, max 600).
.PARAMETER Transport
    Script block receiving a request object (Method, Url, Body, ContentType, MaxBytes, TimeoutSec) and returning the
    200 response body as [byte[]]; throw on any failure.
#>
function Invoke-FidelirStamp {
    [CmdletBinding()]
    param(
        [byte[]]$Data,
        [System.IO.Stream]$Stream,
        [byte[]]$Digest,
        [string]$HashAlg,
        [string]$TsaUrl,
        [string]$PolicyOid,
        [Nullable[double]]$TimeoutSec,
        [scriptblock]$Transport
    )
    $o = [FidelirStampOptions]::new()
    foreach ($k in $PSBoundParameters.Keys) {
        if ($null -ne $o.PSObject.Properties[$k]) { $o.$k = $PSBoundParameters[$k] }
    }
    return [FidelirClient]::Stamp($o)
}
