<?php

declare(strict_types=1);

namespace RoundlyConsulting\RefreshTokens\Exceptions;

/**
 * Thrown when a security-relevant config value is unsafe: an unsupported hashing
 * algorithm, a token length outside the bounds, a per-issue lifetime override
 * out of range, or an access reference longer than its column. Failing loudly stops a one-line typo from silently degrading the
 * token store.
 */
final class InvalidTokenConfigurationException extends RefreshTokenException
{
    /**
     * @param  list<string>  $allowed
     */
    public static function unsupportedAlgorithm(string $algo, array $allowed): self
    {
        return new self(sprintf(
            'Unsupported refresh-tokens hash algorithm [%s]. Allowed: %s.',
            $algo,
            implode(', ', $allowed),
        ));
    }

    public static function tokenLengthTooShort(int $length, int $minimum): self
    {
        return new self(sprintf(
            'refresh-tokens token_length [%d] is below the minimum of %d.',
            $length,
            $minimum,
        ));
    }

    public static function tokenLengthTooLong(int $length, int $maximum): self
    {
        return new self(sprintf(
            'refresh-tokens token_length [%d] is above the maximum of %d.',
            $length,
            $maximum,
        ));
    }

    public static function invalidTtl(int $ttl): self
    {
        return new self(sprintf(
            'refresh-tokens issue ttl [%d] must be at least 1 second.',
            $ttl,
        ));
    }

    public static function invalidAbsoluteTtl(int $ttl): self
    {
        return new self(sprintf(
            'refresh-tokens issue absoluteTtl [%d] must be 0 (uncapped) or more seconds.',
            $ttl,
        ));
    }

    /**
     * Only the length is reported — the reference itself is sensitive.
     */
    public static function accessReferenceTooLong(int $length, int $maximum): self
    {
        return new self(sprintf(
            'refresh-tokens accessReference [%d bytes] exceeds the %d-byte access_reference column.',
            $length,
            $maximum,
        ));
    }

    public static function ipAddressTooLong(int $length, int $maximum): self
    {
        return new self(sprintf(
            'refresh-tokens ipAddress [%d bytes] exceeds the %d-byte ip_address column.',
            $length,
            $maximum,
        ));
    }

    public static function invalidPruneWindow(int $days, int $minimum): self
    {
        return new self(sprintf(
            'refresh-tokens prune window [%d] must be at least %d day(s) to preserve reuse-detection evidence.',
            $days,
            $minimum,
        ));
    }

    public static function notAString(string $key, mixed $value): self
    {
        return new self(sprintf(
            'refresh-tokens config [%s] must be a non-blank string, %s given.',
            $key,
            is_string($value) ? "'{$value}'" : get_debug_type($value),
        ));
    }
}
