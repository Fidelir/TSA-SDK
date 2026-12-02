<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use JsonSerializable;

final class VerifyResult implements JsonSerializable
{
    public function __construct(
        public bool $valid = false,
        public int $exitCode = 2,
        public ?string $serial = null,
        public ?string $genTime = null,
        public ?string $policy = null,
        public ?string $hashAlgorithm = null,
        public ?string $imprint = null,
        public ?string $nonce = null,
        public ?int $chainLength = null,
        public ?string $rootSubject = null,
        /** @var array{method:string,status:string,source:string,thisUpdate:?string,nextUpdate:?string,fallbackUsed:bool}|null */
        public ?array $revocation = null,
        /** @var array<string, array{passed:bool,detail:string}> */
        public array $checks = [],
        /** @var list<string> */
        public array $warnings = [],
        /** @var array{category:string,step:string,message:string}|null */
        public ?array $error = null,
    ) {}

    public static function fail(int $exitCode, string $category, string $step, string $message): self
    {
        return new self(
            valid: false,
            exitCode: $exitCode,
            error: ['category' => $category, 'step' => $step, 'message' => $message],
        );
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'valid' => $this->valid,
            'exitCode' => $this->exitCode,
            'serial' => $this->serial,
            'genTime' => $this->genTime,
            'policy' => $this->policy,
            'hashAlgorithm' => $this->hashAlgorithm,
            'imprint' => $this->imprint,
            'nonce' => $this->nonce,
            'chainLength' => $this->chainLength,
            'rootSubject' => $this->rootSubject,
            'revocation' => $this->revocation,
            'checks' => $this->checks === [] ? (object) [] : $this->checks,
            'warnings' => $this->warnings,
            'error' => $this->error,
        ];
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    public function toJson(): string
    {
        return json_encode(
            $this->toArray(),
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        );
    }
}
