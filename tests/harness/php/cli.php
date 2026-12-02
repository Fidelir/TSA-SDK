#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * JSON-only test harness over the in-memory Fidelir\Tsa PHP SDK. Performs all file I/O.
 *
 * Always prints exactly one JSON document to stdout.
 * Exit codes: 0 success, 1 usage/I/O/network error, 2 cryptographic/policy/chain/revocation failure.
 */

require_once __DIR__ . '/../../../php/src/FidelirTsa.php';

use Fidelir\Tsa\FidelirTsa;
use Fidelir\Tsa\StampResult;
use Fidelir\Tsa\VerifyResult;

const MAX_FILE_BYTES = 16 * 1024 * 1024;

final class HarnessFail extends RuntimeException
{
    public function __construct(public readonly string $category, public readonly string $step, string $message)
    {
        parent::__construct($message);
    }
}

function printUsage(): int
{
    fwrite(STDERR, "Usage: php cli.php <stamp|verify> [options]\n");
    fwrite(STDERR, "  stamp  (--file <path> | --text <str> | --digest <hex>) [--out token.tst] [--hash sha256|sha384|sha512] [--tsa-url URL] [--policy OID] [--include-token-base64]\n");
    fwrite(STDERR, "  verify --token <token.tst> (--file <path> | --text <str> | --digest <hex>) [--nonce HEX] [--policy OID] [--ca root.cer] [--ocsp-url URL] [--crl-url URL] [--offline-crl root.crl] [--offline] [--allow-http] [--allow-private-network]\n");
    return 0;
}

/**
 * @param list<string> $args
 * @param list<string> $valued
 * @param list<string> $booleans
 * @return array{0: array<string,string>, 1: array<string,bool>}
 */
function parseArgs(array $args, array $valued, array $booleans): array
{
    $values = [];
    $flags = [];
    for ($i = 0, $n = count($args); $i < $n; $i++) {
        $a = $args[$i];
        if (!str_starts_with($a, '--')) {
            throw new HarnessFail('usage', 'cli', "unrecognized arguments: {$a}");
        }
        $key = substr($a, 2);
        $inline = null;
        $eq = strpos($key, '=');
        if ($eq !== false) {
            $inline = substr($key, $eq + 1);
            $key = substr($key, 0, $eq);
        }
        if ($inline === null && in_array($key, $booleans, true)) {
            $flags[$key] = true;
        } elseif (in_array($key, $valued, true)) {
            if ($inline === null && $i + 1 >= $n) {
                throw new HarnessFail('usage', 'cli', "argument --{$key}: expected one argument");
            }
            $values[$key] = $inline ?? $args[++$i];
        } else {
            throw new HarnessFail('usage', 'cli', "unrecognized arguments: {$a}");
        }
    }
    return [$values, $flags];
}

function lastError(): string
{
    return error_get_last()['message'] ?? 'unknown error';
}

function readFileCapped(string $path, string $label): string
{
    error_clear_last();
    $h = @fopen($path, 'rb');
    if ($h === false || is_dir($path)) {
        throw new HarnessFail('io', 'input', "Cannot read {$label} file: " . ($h === false ? lastError() : 'is a directory'));
    }
    try {
        $data = @stream_get_contents($h, MAX_FILE_BYTES + 1);
        if ($data === false) {
            throw new HarnessFail('io', 'input', "Cannot read {$label} file: " . lastError());
        }
        if (strlen($data) > MAX_FILE_BYTES) {
            throw new HarnessFail('io', 'input', "{$label} file exceeds " . MAX_FILE_BYTES . ' bytes');
        }
        return $data;
    } finally {
        fclose($h);
    }
}

/**
 * @param array<string,string> $v
 * @return array{data: ?string, digest: ?string, stream: resource|null}
 */
function openInputs(array $v): array
{
    $out = ['data' => $v['text'] ?? null, 'digest' => null, 'stream' => null];
    if (isset($v['digest'])) {
        $d = $v['digest'];
        $bin = preg_match('/^(?:[0-9a-fA-F]{2})+$/D', $d) === 1 ? hex2bin($d) : false;
        if ($bin === false || $bin === '') {
            throw new HarnessFail('usage', 'cli', "Invalid --digest hex: '{$d}'");
        }
        $out['digest'] = $bin;
    }
    if (isset($v['file'])) {
        error_clear_last();
        $h = is_dir($v['file']) ? false : @fopen($v['file'], 'rb');
        if ($h === false) {
            throw new HarnessFail('io', 'input', 'Cannot read input file: ' . (is_dir($v['file']) ? 'is a directory' : lastError()));
        }
        $out['stream'] = $h;
    }
    return $out;
}

function writeAtomic(string $path, string $data): void
{
    $dir = dirname($path);
    if ($dir !== '' && !is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
        throw new RuntimeException(lastError());
    }
    $tmp = $path . '.' . getmypid() . '.tmp';
    if (@file_put_contents($tmp, $data) !== strlen($data)) {
        @unlink($tmp);
        throw new RuntimeException(lastError());
    }
    if (!@rename($tmp, $path)) {
        @unlink($tmp);
        throw new RuntimeException(lastError());
    }
}

function runStamp(array $args): int
{
    $includeB64 = in_array('--include-token-base64', $args, true);
    try {
        [$v] = parseArgs($args, ['file', 'text', 'digest', 'out', 'hash', 'tsa-url', 'policy'], ['include-token-base64']);
        $in = openInputs($v);
        try {
            $res = FidelirTsa::stamp(array_filter([
                'data' => $in['data'],
                'stream' => $in['stream'],
                'digest' => $in['digest'],
                'hashAlg' => $v['hash'] ?? 'sha256',
                'tsaUrl' => $v['tsa-url'] ?? FidelirTsa::DEFAULT_TSA_URL,
                'policyOid' => $v['policy'] ?? FidelirTsa::DEFAULT_POLICY_OID,
            ], static fn ($x) => $x !== null));
        } finally {
            if ($in['stream'] !== null) {
                fclose($in['stream']);
            }
        }
        if ($res->ok && $res->tokenDer !== null) {
            try {
                writeAtomic($v['out'] ?? 'token.tst', $res->tokenDer);
            } catch (RuntimeException $e) {
                throw new HarnessFail('io', 'output', 'Cannot write token file: ' . $e->getMessage());
            }
        }
    } catch (HarnessFail $f) {
        $res = StampResult::fail(1, $f->category, $f->step, $f->getMessage());
    }
    echo $res->toJson($includeB64) . "\n";
    return $res->exitCode;
}

function runVerify(array $args): int
{
    try {
        [$v, $flags] = parseArgs(
            $args,
            ['token', 'file', 'text', 'digest', 'nonce', 'policy', 'ca', 'ocsp-url', 'crl-url', 'offline-crl'],
            ['offline', 'allow-http', 'allow-private-network'],
        );
        if (!isset($v['token'])) {
            throw new HarnessFail('usage', 'cli', 'the following arguments are required: --token');
        }
        $opts = [
            'token' => readFileCapped($v['token'], 'token'),
            'nonce' => $v['nonce'] ?? null,
            'policyOid' => $v['policy'] ?? FidelirTsa::DEFAULT_POLICY_OID,
            'ocspUrl' => $v['ocsp-url'] ?? null,
            'crlUrl' => $v['crl-url'] ?? null,
            'offline' => isset($flags['offline']),
            'allowHttp' => isset($flags['allow-http']),
            'allowPrivateNetwork' => isset($flags['allow-private-network']),
        ];
        if (($v['ca'] ?? '') !== '') {
            $opts['ca'] = readFileCapped($v['ca'], 'CA');
        }
        if (($v['offline-crl'] ?? '') !== '') {
            $opts['offlineCrl'] = readFileCapped($v['offline-crl'], 'CRL');
        }
        $in = openInputs($v);
        try {
            $res = FidelirTsa::verify(array_filter($opts + $in, static fn ($x) => $x !== null));
        } finally {
            if ($in['stream'] !== null) {
                fclose($in['stream']);
            }
        }
    } catch (HarnessFail $f) {
        $res = VerifyResult::fail(1, $f->category, $f->step, $f->getMessage());
    }
    echo $res->toJson() . "\n";
    return $res->exitCode;
}

if ($argc < 2) {
    echo VerifyResult::fail(1, 'usage', 'cli', 'Subcommand required (stamp or verify)')->toJson() . "\n";
    exit(1);
}
$rest = array_slice($argv, 2);
exit(match ($argv[1]) {
    '-h', '--help', 'help' => printUsage(),
    'stamp' => runStamp($rest),
    'verify' => runVerify($rest),
    default => (static function () use ($argv): int {
        echo VerifyResult::fail(1, 'usage', 'cli', "Unknown subcommand \"{$argv[1]}\" (expected stamp or verify)")->toJson() . "\n";
        return 1;
    })(),
});
