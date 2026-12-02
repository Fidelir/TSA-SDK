# Result objects (docs/json-schema.md). Property order is the JSON field order.

class FidelirError {
    [string] $category
    [string] $step
    [string] $message
    FidelirError([string]$c, [string]$s, [string]$m) { $this.category = $c; $this.step = $s; $this.message = $m }
}

class FidelirCheck {
    [bool] $passed
    [string] $detail
    FidelirCheck([bool]$p, [string]$d) { $this.passed = $p; $this.detail = $d }
}

class FidelirRevocation {
    [string] $method
    [string] $status
    [string] $source
    [object] $thisUpdate
    [object] $nextUpdate
    [bool] $fallbackUsed
}

class FidelirStampResult {
    [bool] $ok
    [int] $exitCode
    [object] $status
    [object] $policy
    [object] $hashAlgorithm
    [object] $imprint
    [object] $nonce
    [object] $serial
    [object] $genTime
    [object] $accuracy
    [int] $tokenSize
    [FidelirError] $error
    # DER TimeStampToken on success; never serialized (see ConvertTo-FidelirJson -IncludeTokenBase64).
    [byte[]] $tokenDer

    static [FidelirStampResult] Failure([int]$exitCode, [string]$category, [string]$step, [string]$message, [object]$status) {
        $r = [FidelirStampResult]::new()
        $r.exitCode = $exitCode
        $r.status = $status
        $r.error = [FidelirError]::new($category, $step, $message)
        return $r
    }
}

class FidelirVerifyResult {
    [bool] $valid
    [int] $exitCode = 2
    [object] $serial
    [object] $genTime
    [object] $policy
    [object] $hashAlgorithm
    [object] $imprint
    [object] $nonce
    [object] $chainLength
    [object] $rootSubject
    [FidelirRevocation] $revocation
    [System.Collections.Specialized.OrderedDictionary] $checks = [System.Collections.Specialized.OrderedDictionary]::new()
    [System.Collections.Generic.List[string]] $warnings = [System.Collections.Generic.List[string]]::new()
    [FidelirError] $error

    static [FidelirVerifyResult] Failure([int]$exitCode, [string]$category, [string]$step, [string]$message) {
        $r = [FidelirVerifyResult]::new()
        $r.exitCode = $exitCode
        $r.error = [FidelirError]::new($category, $step, $message)
        return $r
    }
}

<#
.SYNOPSIS
    Serializes a stamp or verify result to the cross-language JSON document (tokenDer is never included).
.PARAMETER IncludeTokenBase64
    Adds "tokenBase64" with the DER token to a successful stamp result.
#>
function ConvertTo-FidelirJson {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true)][object]$Result,
        [switch]$IncludeTokenBase64
    )
    process {
        $map = [ordered]@{}
        foreach ($p in $Result.PSObject.Properties) {
            if ($p.Name -ceq 'tokenDer') { continue }
            $map[$p.Name] = $p.Value
        }
        if ($IncludeTokenBase64 -and $Result -is [FidelirStampResult] -and $null -ne $Result.tokenDer) {
            $map['tokenBase64'] = [Convert]::ToBase64String($Result.tokenDer)
        }
        $map | ConvertTo-Json -Depth 8
    }
}
