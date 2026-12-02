#!/usr/bin/env pwsh
<#
.SYNOPSIS
    JSON-only test harness over the in-memory FidelirTsa PowerShell SDK (stamp | verify). Performs all file I/O.
.DESCRIPTION
    Always prints exactly one JSON document to stdout.
    Exit codes: 0 success, 1 usage/I/O/network error, 2 cryptographic/policy/chain/revocation failure.
#>

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot/../../../powershell/FidelirTsa.psd1" -Force
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$MaxFileBytes = 16 * 1024 * 1024
$DefaultTsaUrl = 'https://trust.fidelir.com/tsa'
$DefaultPolicyOid = '0.4.0.2023.1.1'

class HarnessFail : System.Exception {
    [string] $Category
    [string] $Step
    HarnessFail([string]$category, [string]$step, [string]$message) : base($message) { $this.Category = $category; $this.Step = $step }
}

function New-StampFailure([string]$Category, [string]$Step, [string]$Message) {
    [pscustomobject][ordered]@{
        ok = $false; exitCode = 1; status = $null; policy = $null; hashAlgorithm = $null; imprint = $null; nonce = $null
        serial = $null; genTime = $null; accuracy = $null; tokenSize = 0
        error = [ordered]@{ category = $Category; step = $Step; message = $Message }
    }
}

function New-VerifyFailure([string]$Category, [string]$Step, [string]$Message) {
    [pscustomobject][ordered]@{
        valid = $false; exitCode = 1; serial = $null; genTime = $null; policy = $null; hashAlgorithm = $null; imprint = $null
        nonce = $null; chainLength = $null; rootSubject = $null; revocation = $null; checks = [ordered]@{}; warnings = @()
        error = [ordered]@{ category = $Category; step = $Step; message = $Message }
    }
}

function Write-Result($Result, [switch]$IncludeTokenBase64) {
    [Console]::Out.Write((ConvertTo-FidelirJson $Result -IncludeTokenBase64:$IncludeTokenBase64) + "`n")
    [Console]::Out.Flush()
}

function Show-Usage {
    [Console]::Error.WriteLine('Usage: pwsh cli.ps1 <stamp|verify> [options]')
    [Console]::Error.WriteLine('  stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--hash sha256|sha384|sha512] [--tsa-url URL] [--policy OID] [--include-token-base64]')
    [Console]::Error.WriteLine('  verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID] [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline] [--allow-http] [--allow-private-network]')
}

function Get-Message([System.Exception]$e) {
    while ($e -is [System.Management.Automation.MethodInvocationException] -and $null -ne $e.InnerException) { $e = $e.InnerException }
    return $e.Message
}

# Returns @{ values = @{}; flags = @{} }.
function Read-Args([string[]]$Argv, [string[]]$Valued, [string[]]$Booleans) {
    $values = @{}
    $flags = @{}
    for ($i = 0; $i -lt $Argv.Count; $i++) {
        $a = $Argv[$i]
        if (-not $a.StartsWith('--')) { throw [HarnessFail]::new('usage', 'cli', "unrecognized arguments: $a") }
        $key = $a.Substring(2)
        $inline = $null
        $eq = $key.IndexOf('=')
        if ($eq -ge 0) {
            $inline = $key.Substring($eq + 1)
            $key = $key.Substring(0, $eq)
        }
        if ($null -eq $inline -and $Booleans -ccontains $key) {
            $flags[$key] = $true
        } elseif ($Valued -ccontains $key) {
            if ($null -eq $inline -and $i + 1 -ge $Argv.Count) { throw [HarnessFail]::new('usage', 'cli', "argument --${key}: expected one argument") }
            if ($null -ne $inline) { $values[$key] = $inline } else { $i++; $values[$key] = $Argv[$i] }
        } else {
            throw [HarnessFail]::new('usage', 'cli', "unrecognized arguments: $a")
        }
    }
    return @{ values = $values; flags = $flags }
}

function Read-FileCapped([string]$Path, [string]$Label) {
    try {
        $fs = [System.IO.File]::OpenRead($Path)
    } catch {
        throw [HarnessFail]::new('io', 'input', "Cannot read $Label file: $(Get-Message $_.Exception)")
    }
    try {
        $ms = [System.IO.MemoryStream]::new()
        $buf = [byte[]]::new(64 * 1024)
        while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
            if ($ms.Length + $n -gt $MaxFileBytes) { throw [HarnessFail]::new('io', 'input', "$Label file exceeds $MaxFileBytes bytes") }
            $ms.Write($buf, 0, $n)
        }
        return , $ms.ToArray()
    } catch [HarnessFail] {
        throw
    } catch {
        throw [HarnessFail]::new('io', 'input', "Cannot read $Label file: $(Get-Message $_.Exception)")
    } finally {
        $fs.Dispose()
    }
}

# --text and --digest stay in memory; --file is opened as a caller-owned stream.
function Open-Inputs([hashtable]$Values) {
    $inputs = @{}
    if ($Values.ContainsKey('text')) { $inputs['Data'] = [System.Text.UTF8Encoding]::new($false).GetBytes($Values['text']) }
    if ($Values.ContainsKey('digest')) {
        $d = $Values['digest']
        if ($d -cnotmatch '^(?:[0-9a-fA-F]{2})+\z') { throw [HarnessFail]::new('usage', 'cli', "Invalid --digest hex: '$d'") }
        $inputs['Digest'] = [Convert]::FromHexString($d)
    }
    if ($Values.ContainsKey('file')) {
        try {
            $inputs['Stream'] = [System.IO.File]::OpenRead($Values['file'])
        } catch {
            throw [HarnessFail]::new('io', 'input', "Cannot read input file: $(Get-Message $_.Exception)")
        }
    }
    return $inputs
}

function Write-Atomic([string]$Path, [byte[]]$Data) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $dir = [System.IO.Path]::GetDirectoryName($full)
    if (-not [string]::IsNullOrEmpty($dir)) { [void][System.IO.Directory]::CreateDirectory($dir) }
    $tmp = "$full.$PID.tmp"
    try {
        $fs = [System.IO.FileStream]::new($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
        try {
            $fs.Write($Data, 0, $Data.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        [System.IO.File]::Move($tmp, $full, $true)
    } catch {
        try { [System.IO.File]::Delete($tmp) } catch { }
        throw
    }
}

function Invoke-Stamp([string[]]$Argv) {
    $includeB64 = $Argv -ccontains '--include-token-base64'
    try {
        $parsed = Read-Args $Argv @('file', 'text', 'digest', 'out', 'hash', 'tsa-url', 'policy') @('include-token-base64')
        $v = $parsed.values
        $inputs = Open-Inputs $v
        try {
            $params = @{
                HashAlg   = if ($v.ContainsKey('hash')) { $v['hash'] } else { 'sha256' }
                TsaUrl    = if ($v.ContainsKey('tsa-url')) { $v['tsa-url'] } else { $DefaultTsaUrl }
                PolicyOid = if ($v.ContainsKey('policy')) { $v['policy'] } else { $DefaultPolicyOid }
            }
            foreach ($k in $inputs.Keys) { $params[$k] = $inputs[$k] }
            $res = Invoke-FidelirStamp @params
        } finally {
            if ($inputs.ContainsKey('Stream')) { $inputs['Stream'].Dispose() }
        }
        if ($res.ok -and $null -ne $res.tokenDer) {
            $out = if ($v.ContainsKey('out')) { $v['out'] } else { 'token.tst' }
            try {
                Write-Atomic $out $res.tokenDer
            } catch {
                throw [HarnessFail]::new('io', 'output', "Cannot write token file: $(Get-Message $_.Exception)")
            }
        }
    } catch [HarnessFail] {
        $res = New-StampFailure $_.Exception.Category $_.Exception.Step $_.Exception.Message
        $includeB64 = $false
    }
    Write-Result $res -IncludeTokenBase64:$includeB64
    return $res.exitCode
}

function Invoke-Verify([string[]]$Argv) {
    try {
        $parsed = Read-Args $Argv @('token', 'file', 'text', 'digest', 'nonce', 'policy', 'ca', 'ocsp-url', 'crl-url', 'offline-crl') @('offline', 'allow-http', 'allow-private-network')
        $v = $parsed.values
        $f = $parsed.flags
        if (-not $v.ContainsKey('token')) { throw [HarnessFail]::new('usage', 'cli', 'the following arguments are required: --token') }
        $params = @{
            Token               = Read-FileCapped $v['token'] 'token'
            PolicyOid           = if ($v.ContainsKey('policy')) { $v['policy'] } else { $DefaultPolicyOid }
            Offline             = $f.ContainsKey('offline')
            AllowHttp           = $f.ContainsKey('allow-http')
            AllowPrivateNetwork = $f.ContainsKey('allow-private-network')
        }
        foreach ($pair in @(@('nonce', 'Nonce'), @('ocsp-url', 'OcspUrl'), @('crl-url', 'CrlUrl'))) {
            if ($v.ContainsKey($pair[0])) { $params[$pair[1]] = $v[$pair[0]] }
        }
        if ($v.ContainsKey('ca') -and $v['ca'] -ne '') { $params['Ca'] = Read-FileCapped $v['ca'] 'CA' }
        if ($v.ContainsKey('offline-crl') -and $v['offline-crl'] -ne '') { $params['OfflineCrl'] = Read-FileCapped $v['offline-crl'] 'CRL' }
        $inputs = Open-Inputs $v
        try {
            foreach ($k in $inputs.Keys) { $params[$k] = $inputs[$k] }
            $res = Test-FidelirTimestamp @params
        } finally {
            if ($inputs.ContainsKey('Stream')) { $inputs['Stream'].Dispose() }
        }
    } catch [HarnessFail] {
        $res = New-VerifyFailure $_.Exception.Category $_.Exception.Step $_.Exception.Message
    }
    Write-Result $res
    return $res.exitCode
}

if ($args.Count -lt 1) {
    Write-Result (New-VerifyFailure 'usage' 'cli' 'Subcommand required (stamp or verify)')
    exit 1
}
$sub = [string]$args[0]
$rest = [string[]]@($args | Select-Object -Skip 1)
switch -CaseSensitive ($sub) {
    { $_ -in '-h', '--help', 'help' } { Show-Usage; exit 0 }
    'stamp' { exit (Invoke-Stamp $rest) }
    'verify' { exit (Invoke-Verify $rest) }
}
Write-Result (New-VerifyFailure 'usage' 'cli' "Unknown subcommand `"$sub`" (expected stamp or verify)")
exit 1
