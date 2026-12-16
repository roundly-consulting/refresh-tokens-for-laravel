<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schema;
use RoundlyConsulting\Crypto\Random\Token;
use RoundlyConsulting\PackageToolkit\Enums\KeyType;
use RoundlyConsulting\RefreshTokens\Enums\DeviceType;
use RoundlyConsulting\RefreshTokens\Enums\RedemptionFailure;
use RoundlyConsulting\RefreshTokens\Enums\RevocationReason;
use RoundlyConsulting\RefreshTokens\Exceptions\InvalidTokenConfigurationException;
use RoundlyConsulting\RefreshTokens\Exceptions\InvalidTokenFamilyException;
use RoundlyConsulting\RefreshTokens\Exceptions\SessionNotFoundException;
use RoundlyConsulting\RefreshTokens\Support\PruneWindow;
use RoundlyConsulting\RefreshTokens\Support\RefreshTokenBlueprint;
use RoundlyConsulting\RefreshTokens\Support\TokenHasher;
use RoundlyConsulting\RefreshTokens\Support\TokenModel;

/*
 * The contract fixtures the Rust twin (refresh-tokens-for-rust-laravel) copies byte-identical:
 * the refresh_tokens table's SQLite schema, and the wire shapes that must never drift between
 * the twins: the at-rest digests (a token minted by one twin must verify in the other's
 * table), the token shape, the enum values stored in the table and every exception message.
 * Run with REFRESH_TOKENS_WRITE_CONTRACT=1 to rewrite them. Only SQLite with bigint owner keys
 * produces them.
 */

function refreshTokensContract(string $name, string $actual): void
{
    $path = __DIR__.'/../Fixtures/contract/'.$name;

    if (getenv('REFRESH_TOKENS_WRITE_CONTRACT') === '1') {
        @mkdir(dirname($path), 0777, true);
        file_put_contents($path, $actual);
    }

    expect($actual)->toBe((string) file_get_contents($path), "contract fixture [{$name}]");
}

/** @param array<mixed> $value */
function refreshTokensContractJson(array $value): string
{
    return json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
}

beforeEach(function (): void {
    if (Schema::getConnection()->getDriverName() !== 'sqlite' || TokenModel::keyType() !== KeyType::BigInt) {
        $this->markTestSkipped('The contract fixtures come from SQLite with bigint owner keys.');
    }
});

it('matches the schema contract fixture', function (): void {
    $table = TokenModel::table();

    $indexes = array_map(static fn (array $index): array => [
        'name' => $index['name'],
        'columns' => $index['columns'],
        'unique' => (bool) $index['unique'],
        'primary' => (bool) $index['primary'],
    ], Schema::getIndexes($table));
    usort($indexes, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));

    $foreignKeys = array_map(static fn (array $key): array => [
        'columns' => $key['columns'],
        'foreign_table' => $key['foreign_table'],
        'foreign_columns' => $key['foreign_columns'],
        'on_update' => strtolower((string) $key['on_update']),
        'on_delete' => strtolower((string) $key['on_delete']),
    ], Schema::getForeignKeys($table));

    refreshTokensContract('schema.sqlite.json', refreshTokensContractJson([
        $table => [
            'columns' => array_map(static fn (array $column): array => [
                'name' => $column['name'],
                'type' => strtolower((string) $column['type']),
                'nullable' => (bool) $column['nullable'],
                'default' => $column['default'],
                'auto_increment' => (bool) $column['auto_increment'],
            ], Schema::getColumns($table)),
            'indexes' => $indexes,
            'foreign_keys' => $foreignKeys,
        ],
    ]));
});

it('matches the wire contract fixture', function (): void {
    // The at-rest parity vectors (see AtRestDigestParityTest): a fixed plaintext and a pepper
    // with surrounding whitespace and a non-breaking space, used verbatim.
    $plaintext = 'rt_fixed_plaintext_for_at_rest_parity_0123456789';
    $pepper = "pepper-\u{00A0} verbatim  ";

    $digests = [];

    foreach (TokenHasher::allowedAlgorithms() as $algorithm) {
        config()->set('refresh-tokens.hash.algo', $algorithm);

        config()->set('refresh-tokens.hash.key', null);
        $plain = (new TokenHasher)->hash($plaintext);

        config()->set('refresh-tokens.hash.key', $pepper);
        $peppered = (new TokenHasher)->hash($plaintext);

        $digests[$algorithm] = ['plain' => $plain, 'peppered' => $peppered];
    }

    config()->set('refresh-tokens.hash.algo', 'sha256');

    // Whitespace-looking peppers: the blank check strips only " \t\n\r\0\x0B", so a pepper made
    // of NBSP, an em space or a form feed is a real pepper, while one made of that set is none.
    // The set is pinned (owner Q8), so the form feed answers the same on every PHP version.
    $blankLike = [];

    foreach (["\u{00A0}\u{2003}\u{00A0}", " \t\n\r\0\x0B", "\0", "\x0C"] as $candidate) {
        config()->set('refresh-tokens.hash.key', $candidate);
        $blankLike[] = ['pepper' => $candidate, 'sha256' => (new TokenHasher)->hash($plaintext)];
    }

    config()->set('refresh-tokens.hash.key', null);

    Artisan::call('refresh-tokens:prune', ['--days' => '0']);
    $invalidDays = trim(Artisan::output());
    Artisan::call('refresh-tokens:prune');
    $pruned = trim(Artisan::output());

    $values = static fn (array $cases): array => array_map(static fn (BackedEnum $case): string|int => $case->value, $cases);

    refreshTokensContract('wire.json', refreshTokensContractJson([
        'hash' => [
            'plaintext' => $plaintext,
            'pepper' => $pepper,
            'algorithms' => TokenHasher::allowedAlgorithms(),
            'digests' => $digests,
            'blank_like_peppers' => $blankLike,
        ],
        'token' => [
            'default_length' => (new TokenHasher)->length(),
            'generated_length' => strlen((new TokenHasher)->generate()),
            'minimum_length' => TokenHasher::MINIMUM_TOKEN_LENGTH,
            'maximum_length' => TokenHasher::MAXIMUM_TOKEN_LENGTH,
            'crypto_minimum_length' => Token::MINIMUM_LENGTH,
            'access_reference_max_bytes' => RefreshTokenBlueprint::ACCESS_REFERENCE_LENGTH,
        ],
        'enums' => [
            'revocation_reason' => $values(RevocationReason::cases()),
            'device_type' => $values(DeviceType::cases()),
            'redemption_failure' => $values(RedemptionFailure::cases()),
        ],
        'errors' => [
            'unsupported_algorithm' => InvalidTokenConfigurationException::unsupportedAlgorithm('md5', TokenHasher::allowedAlgorithms())->getMessage(),
            'token_length_too_short' => InvalidTokenConfigurationException::tokenLengthTooShort(16, TokenHasher::MINIMUM_TOKEN_LENGTH)->getMessage(),
            'token_length_too_long' => InvalidTokenConfigurationException::tokenLengthTooLong(5000, TokenHasher::MAXIMUM_TOKEN_LENGTH)->getMessage(),
            'invalid_ttl' => InvalidTokenConfigurationException::invalidTtl(0)->getMessage(),
            'invalid_absolute_ttl' => InvalidTokenConfigurationException::invalidAbsoluteTtl(-1)->getMessage(),
            'access_reference_too_long' => InvalidTokenConfigurationException::accessReferenceTooLong(65, RefreshTokenBlueprint::ACCESS_REFERENCE_LENGTH)->getMessage(),
            'ip_address_too_long' => InvalidTokenConfigurationException::ipAddressTooLong(46, RefreshTokenBlueprint::IP_ADDRESS_LENGTH)->getMessage(),
            'invalid_prune_window' => InvalidTokenConfigurationException::invalidPruneWindow(0, 1)->getMessage(),
            'not_a_string' => InvalidTokenConfigurationException::notAString('refresh-tokens.table', '   ')->getMessage(),
            'family_unknown_for_owner' => InvalidTokenFamilyException::unknownForOwner('0190a5c4-1111-7000-8000-000000000001')->getMessage(),
            'family_reuse_revoked' => InvalidTokenFamilyException::reuseRevoked('0190a5c4-1111-7000-8000-000000000001')->getMessage(),
            'family_ended' => InvalidTokenFamilyException::ended('0190a5c4-1111-7000-8000-000000000001')->getMessage(),
            'family_expired' => InvalidTokenFamilyException::expired('0190a5c4-1111-7000-8000-000000000001')->getMessage(),
            'family_malformed' => InvalidTokenFamilyException::malformed('not-a-uuid')->getMessage(),
            'family_already_exists' => InvalidTokenFamilyException::alreadyExists('0190a5c4-1111-7000-8000-000000000001')->getMessage(),
            'family_ambiguous' => InvalidTokenFamilyException::ambiguous()->getMessage(),
            'session_not_found' => SessionNotFoundException::forId(42)->getMessage(),
        ],
        'prune' => [
            'minimum_days' => PruneWindow::MINIMUM_DAYS,
            'default_days' => PruneWindow::DEFAULT_DAYS,
            'invalid_days_option' => $invalidDays,
            'pruned' => $pruned,
        ],
    ]));
});
