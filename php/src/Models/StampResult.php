<?php

declare(strict_types=1);

namespace Fidelir\Tsa;

use JsonSerializable;

final class StampResult implements JsonSerializable
{
    public function __construct(
        public bool $ok,
        public int $exitCode,
        public ?string $status = null,
        public ?string $policy = null,
        public ?string $hashAlgorithm = null,
        public ?string $imprint = null,
        public ?string $nonce = null,
        public ?string $serial = null,
        public ?string $genTime = null,
        public ?string $accuracy = null,
        public int $tokenSize = 0,
        /** DER TimeStampToken on success (binary; serialized only as tokenBase64 on request). */
        public ?string $tokenDer = null,
        /** @var array{category:string,step:string,message:string}|null */
        public ?array $error = null,
    ) {}

    public static function fail(int $exitCode, string $category, string $step, string $message): self
    {
        return new self(
            ok: false,
            exitCode: $exitCode,
            error: ['category' => $category, 'step' => $step, 'message' => $message],
        );
    }

    /** @return array<string, mixed> */
    public function toArray(bool $includeTokenBase64 = false): array
    {
        $data = [
            'ok' => $this->ok,
            'exitCode' => $this->exitCode,
            'status' => $this->status,
            'policy' => $this->policy,
            'hashAlgorithm' => $this->hashAlgorithm,
            'imprint' => $this->imprint,
            'nonce' => $this->nonce,
            'serial' => $this->serial,
            'genTime' => $this->genTime,
            'accuracy' => $this->accuracy,
            'tokenSize' => $this->tokenSize,
            'error' => $this->error,
        ];
        if ($includeTokenBase64 && $this->tokenDer !== null) {
            $data['tokenBase64'] = base64_encode($this->tokenDer);
        }
        return $data;
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return $this->toArray(false);
    }

    public function toJson(bool $includeTokenBase64 = false): string
    {
        return json_encode(
            $this->toArray($includeTokenBase64),
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        );
    }
}
