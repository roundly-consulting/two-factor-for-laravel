<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use RoundlyConsulting\Crypto\Codec\Base32;
use RoundlyConsulting\TwoFactor\DataTransferObjects\TwoFactorSetup;
use RoundlyConsulting\TwoFactor\DataTransferObjects\TwoFactorStatus;
use RoundlyConsulting\TwoFactor\DataTransferObjects\VerificationResult;
use RoundlyConsulting\TwoFactor\Enums\RecoveryCodeStorage;
use RoundlyConsulting\TwoFactor\Enums\TwoFactorMethod;
use RoundlyConsulting\TwoFactor\Events\RecoveryCodeConsumed;
use RoundlyConsulting\TwoFactor\Events\RecoveryCodesRegenerated;
use RoundlyConsulting\TwoFactor\Events\TwoFactorConfirmed;
use RoundlyConsulting\TwoFactor\Events\TwoFactorDisabled;
use RoundlyConsulting\TwoFactor\Events\TwoFactorEnrolmentStarted;
use RoundlyConsulting\TwoFactor\Events\TwoFactorRateLimited;
use RoundlyConsulting\TwoFactor\Events\TwoFactorReplayDetected;
use RoundlyConsulting\TwoFactor\Events\TwoFactorVerificationFailed;
use RoundlyConsulting\TwoFactor\Events\TwoFactorVerified;
use RoundlyConsulting\TwoFactor\Exceptions\InvalidTwoFactorCodeException;
use RoundlyConsulting\TwoFactor\Exceptions\InvalidTwoFactorConfigException;
use RoundlyConsulting\TwoFactor\Exceptions\TwoFactorAlreadyEnabledException;
use RoundlyConsulting\TwoFactor\Exceptions\TwoFactorException;
use RoundlyConsulting\TwoFactor\Exceptions\TwoFactorNotPendingException;
use RoundlyConsulting\TwoFactor\Exceptions\TwoFactorRateLimitedException;
use RoundlyConsulting\TwoFactor\Facades\TwoFactor;
use RoundlyConsulting\TwoFactor\Support\RecoveryCodeManager;
use RoundlyConsulting\TwoFactor\Support\TotpInput;
use RoundlyConsulting\TwoFactor\Testing\TwoFactorFake;
use RoundlyConsulting\TwoFactor\Tests\Fixtures\TwoFactorUser;

/*
 * The contract fixtures the Rust twin (two-factor-for-rust-laravel) copies byte-identical: the
 * columns the migration adds (SQLite), TOTP codes and verification, provisioning URIs, recovery-code
 * normalisation and storage, the PHP-written column values, the DTOs' JSON, every message and a
 * scripted login flow with its events and lockout. Run with TWO_FACTOR_WRITE_CONTRACT=1 to rewrite
 * them; otherwise each is recomputed and must match. Only SQLite produces them.
 */

function twoFactorContract(string $name, string $actual): void
{
    $path = __DIR__.'/../Fixtures/contract/'.$name;

    if (getenv('TWO_FACTOR_WRITE_CONTRACT') === '1') {
        @mkdir(dirname($path), 0777, true);
        file_put_contents($path, $actual);
    }

    expect($actual)->toBe((string) file_get_contents($path), "contract fixture [{$name}]");
}

/**
 * The committed fixture, decoded, or null while it is being written. Random values (bcrypt salts,
 * encryption IVs) are generated once; later runs check them and keep them.
 *
 * @return array<string, mixed>|null
 */
function twoFactorContractExisting(string $name): ?array
{
    $path = __DIR__.'/../Fixtures/contract/'.$name;

    if (getenv('TWO_FACTOR_WRITE_CONTRACT') === '1' || ! is_file($path)) {
        return null;
    }

    /** @var array<string, mixed> */
    return json_decode((string) file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);
}

/** @param array<mixed> $value */
function twoFactorContractJson(array $value): string
{
    return json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
}

/**
 * The exception a call throws, as `{error: <class basename>, message}`, or its value.
 */
function twoFactorContractOutcome(callable $call): mixed
{
    try {
        return $call();
    } catch (TwoFactorException $e) {
        return ['error' => class_basename($e), 'message' => $e->getMessage()];
    }
}

/** RFC 6238 appendix B keys, base32: SHA-1 20 bytes, SHA-256 32, SHA-512 64. */
function twoFactorContractSecrets(): array
{
    return [
        'sha1' => Base32::encode('12345678901234567890'),
        'sha256' => Base32::encode('12345678901234567890123456789012'),
        'sha512' => Base32::encode('1234567890123456789012345678901234567890123456789012345678901234'),
    ];
}

beforeEach(function (): void {
    if (Schema::getConnection()->getDriverName() !== 'sqlite') {
        $this->markTestSkipped('The contract fixtures come from SQLite.');
    }
});

it('matches the schema contract fixture', function (): void {
    config(['two-factor.table' => 'contract_users']);

    Schema::create('contract_users', function (Blueprint $table): void {
        $table->id();
        $table->timestamps();
    });

    // The published stub, exactly as a host runs it.
    $stub = require __DIR__.'/../../database/migrations/add_two_factor_columns_to_users_table.php.stub';
    $stub->up();

    $columns = array_map(static fn (array $column): array => [
        'name' => $column['name'],
        'type' => strtolower((string) $column['type']),
        'nullable' => (bool) $column['nullable'],
        'default' => $column['default'],
        'auto_increment' => (bool) $column['auto_increment'],
    ], Schema::getColumns('contract_users'));

    $indexes = array_map(static fn (array $index): array => [
        'name' => $index['name'],
        'columns' => $index['columns'],
        'unique' => (bool) $index['unique'],
        'primary' => (bool) $index['primary'],
    ], Schema::getIndexes('contract_users'));
    usort($indexes, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));

    twoFactorContract('schema.sqlite.json', twoFactorContractJson([
        'contract_users' => ['columns' => $columns, 'indexes' => $indexes, 'foreign_keys' => []],
    ]));
});

it('matches the totp contract fixture', function (): void {
    $secrets = twoFactorContractSecrets();
    $instants = [59, 1_111_111_109, 1_234_567_890, 1_700_000_000, 2_000_000_000];

    $codes = [];
    foreach (['sha1', 'sha256', 'sha512'] as $algorithm) {
        foreach ([[6, 30], [8, 30], [6, 60], [8, 15]] as [$digits, $period]) {
            config(['two-factor.algorithm' => $algorithm, 'two-factor.digits' => $digits, 'two-factor.period' => $period]);

            foreach ($instants as $at) {
                $codes[] = [
                    'algorithm' => $algorithm,
                    'digits' => $digits,
                    'period' => $period,
                    'secret' => $secrets[$algorithm],
                    'at' => $at,
                    'code' => TwoFactor::currentCode($secrets[$algorithm], $at),
                ];
            }
        }
    }

    config(['two-factor.algorithm' => 'sha1', 'two-factor.digits' => 6, 'two-factor.period' => 30]);
    $now = 1_700_000_000;
    Carbon::setTestNow(Carbon::createFromTimestamp($now));

    $verify = [];
    foreach ([-90, -60, -30, 0, 30, 60, 90] as $offset) {
        $code = TwoFactor::currentCode($secrets['sha1'], $now + $offset);

        foreach ([null, 0, 1, 2] as $window) {
            $matched = TwoFactor::verify($secrets['sha1'], $code, $window);
            $verify[] = ['now' => $now, 'offset' => $offset, 'code' => $code, 'window' => $window, 'timestep' => $matched === false ? null : $matched];
        }
    }

    foreach (['', '12345', '1234567', '12345a', ' 123456', '000000'] as $code) {
        $matched = TwoFactor::verify($secrets['sha1'], $code);
        $verify[] = ['now' => $now, 'offset' => null, 'code' => $code, 'window' => null, 'timestep' => $matched === false ? null : $matched];
    }

    Carbon::setTestNow();

    $normalize = [];
    foreach ([6, 8] as $digits) {
        config(['two-factor.digits' => $digits]);

        foreach (['123456', '123 456', '123-456', ' 123456 ', '12 34 56', '123--456', '1234 5678', '1234-5678', '12345678', '123456789', '12345a', '１２３４５６', 'ABCDE-12345', ''] as $typed) {
            $normalize[] = ['digits' => $digits, 'typed' => $typed, 'normalized' => TotpInput::normalize($typed)];
        }
    }

    config(['two-factor.digits' => 6]);

    $uris = [];
    foreach ([
        ['secret' => 'JBSWY3DPEHPK3PXP', 'label' => 'user+tag@acme.io', 'issuer' => null, 'config_issuer' => 'Acme Corp', 'app_name' => 'App', 'algorithm' => 'sha1', 'digits' => 6, 'period' => 30],
        ['secret' => 'JBSWY3DPEHPK3PXP', 'label' => 'user@acme.io', 'issuer' => null, 'config_issuer' => null, 'app_name' => 'Fallback App', 'algorithm' => 'sha1', 'digits' => 6, 'period' => 30],
        ['secret' => 'JBSWY3DPEHPK3PXP', 'label' => 'jane@acme.io', 'issuer' => '', 'config_issuer' => '', 'app_name' => 'Fallback App', 'algorithm' => 'sha1', 'digits' => 6, 'period' => 30],
        ['secret' => 'JBSWY3DPEHPK3PXP', 'label' => 'jane@acme.io', 'issuer' => 'Tenant: Ünïcode/Ω', 'config_issuer' => 'Acme', 'app_name' => 'App', 'algorithm' => 'sha256', 'digits' => 8, 'period' => 60],
        ['secret' => $secrets['sha512'], 'label' => 'a b:c?d&e=f', 'issuer' => '  ', 'config_issuer' => 'Acme ~ Co.', 'app_name' => 'App', 'algorithm' => 'sha512', 'digits' => 7, 'period' => 15],
    ] as $case) {
        config([
            'two-factor.issuer' => $case['config_issuer'],
            'app.name' => $case['app_name'],
            'two-factor.algorithm' => $case['algorithm'],
            'two-factor.digits' => $case['digits'],
            'two-factor.period' => $case['period'],
        ]);

        $uris[] = [...$case, 'uri' => TwoFactor::provisioningUri($case['secret'], $case['label'], $case['issuer'])];
    }

    config(['two-factor.issuer' => null, 'two-factor.algorithm' => 'sha1', 'two-factor.digits' => 6, 'two-factor.period' => 30]);

    $lengths = [];
    foreach ([16, 17, 19, 22, 24, 32, 4096] as $length) {
        $secret = TwoFactor::generateSecret($length);
        $lengths[] = ['requested' => $length, 'length' => strlen($secret), 'decodes' => strlen(Base32::decode($secret))];
    }

    $errors = [
        ['call' => 'generate_secret', 'argument' => 15, 'outcome' => twoFactorContractOutcome(static fn () => TwoFactor::generateSecret(15))],
        ['call' => 'generate_secret', 'argument' => 4097, 'outcome' => twoFactorContractOutcome(static fn () => TwoFactor::generateSecret(4097))],
        ['call' => 'verify_window', 'argument' => 3, 'outcome' => twoFactorContractOutcome(static fn () => TwoFactor::verify('JBSWY3DPEHPK3PXP', '123456', 3))],
    ];
    foreach (['not base32!', 'JBSWY3DP=', 'jbswy3dpehpk3pxp', 'JBSWY3DPEHPK3PXQ', '', 'JBSWY3DP', 'AAAAAAAAAAAAAAAA'] as $secret) {
        $errors[] = ['call' => 'current_code', 'argument' => $secret, 'outcome' => twoFactorContractOutcome(static fn () => TwoFactor::currentCode($secret, 1_700_000_000))];
        $errors[] = ['call' => 'provisioning_uri', 'argument' => $secret, 'outcome' => twoFactorContractOutcome(static fn () => TwoFactor::provisioningUri($secret, 'jane@acme.io', 'Acme'))];
    }

    twoFactorContract('totp.json', twoFactorContractJson([
        'codes' => $codes,
        'verify' => $verify,
        'normalize' => $normalize,
        'provisioning_uris' => $uris,
        'secret_lengths' => $lengths,
        'errors' => $errors,
    ]));
});

it('matches the recovery-codes contract fixture', function (): void {
    $normalize = new ReflectionMethod(RecoveryCodeManager::class, 'normalize');

    $typed = [
        'ABCDE-12345', 'abcde-12345', 'abcde12345', 'ABCDE 12345', ' abcde - 12345 ', 'AB CD E1 23 45', 'ABCDO-1O345',
        'abcdefghij', 'ABCDE-1234', 'ABCDE-123456', 'ABCDE_12345', 'ÄBCDE-12345', 'imported-code-of-another-shape',
        '  padded imported  ', '', 'abcde--12345',
    ];

    $normalized = array_map(static fn (string $code): array => [
        'typed' => $code,
        'normalized' => $normalize->invoke(null, $code),
    ], $typed);

    $stored = ['ABCDE-12345', 'FGHJK-67890', 'abcde-0o0o0', 'imported-code-of-another-shape'];
    $manager = new RecoveryCodeManager;

    $matches = array_map(static fn (string $code): array => [
        'typed' => $code,
        'matched' => $manager->match($stored, $code),
        'remaining' => $manager->consume($stored, $code),
    ], [...$typed, 'fghjk67890', 'ABCDE-00000', 'IMPORTED-CODE-OF-ANOTHER-SHAPE']);

    // A Laravel 'array' cast writes json_encode with no flags: slashes and non-ASCII escaped.
    $user = TwoFactorUser::factory()->create();
    $list = ['ABCDE-12345', 'a/b\\c"d', 'ünï €', "tab\tnew\nline", '😀'];
    config(['two-factor.recovery_codes.storage' => 'hashed']);
    $plain = TwoFactorUser::query()->findOrFail($user->getKey());
    $plain->setAttribute('two_factor_recovery_codes', $list);
    $plain->save();

    $existing = twoFactorContractExisting('recovery-codes.json');
    $hashes = [];
    foreach (['ABCDE-12345', 'FGHJK-67890'] as $index => $code) {
        $hash = $existing['hashes'][$index]['hash'] ?? Hash::make($code);
        expect(Hash::check($code, $hash))->toBeTrue();
        $hashes[] = ['code' => $code, 'hash' => $hash];
    }

    twoFactorContract('recovery-codes.json', twoFactorContractJson([
        'alphabet' => 'ABCDEFGHIJKLMNPQRSTUVWXYZ0123456789',
        'normalize' => $normalized,
        'stored' => $stored,
        'matches' => $matches,
        'json_column' => [
            'list' => $list,
            'stored' => DB::table('users')->where('id', $user->getKey())->value('two_factor_recovery_codes'),
        ],
        'hashes' => $hashes,
    ]));
});

it('matches the storage contract fixture', function (): void {
    $secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    $codes = ['ABCDE-12345', 'FGHJK-67890', 'KLMNP-24680'];
    $rows = [];

    $existing = twoFactorContractExisting('storage.json');

    foreach (['encrypted', 'hashed'] as $index => $storage) {
        config(['two-factor.recovery_codes.storage' => $storage]);
        $user = TwoFactorUser::factory()->create();

        if ($existing === null) {
            $manager = new RecoveryCodeManager(RecoveryCodeStorage::from($storage));
            $user->setAttribute('two_factor_secret', $secret);
            $user->setAttribute('two_factor_recovery_codes', $manager->forStorage($codes));
            $user->setAttribute('two_factor_confirmed_at', CarbonImmutable::createFromTimestamp(1_700_000_000));
            $user->save();
        } else {
            DB::table('users')->where('id', $user->getKey())->update([
                'two_factor_secret' => $existing['rows'][$index]['two_factor_secret'],
                'two_factor_recovery_codes' => $existing['rows'][$index]['two_factor_recovery_codes'],
                'two_factor_confirmed_at' => '2023-11-14 22:13:20',
            ]);
        }

        $raw = $existing['rows'][$index] ?? DB::table('users')->where('id', $user->getKey())->first(['two_factor_secret', 'two_factor_recovery_codes']);

        // PHP reads what it wrote: the secret, and every code as a working recovery code.
        $fresh = TwoFactorUser::query()->findOrFail($user->getKey());
        expect($fresh->twoFactorSecret())->toBe($secret)
            ->and($fresh->hasTwoFactorEnabled())->toBeTrue()
            ->and(TwoFactor::for($fresh)->attempt(strtolower(str_replace('-', '', $codes[1]))))
            ->verified->toBeTrue()->remainingRecoveryCodes->toBe(2);

        $rows[] = [
            'storage' => $storage,
            'two_factor_secret' => is_array($raw) ? $raw['two_factor_secret'] : $raw->two_factor_secret,
            'two_factor_recovery_codes' => is_array($raw) ? $raw['two_factor_recovery_codes'] : $raw->two_factor_recovery_codes,
        ];
    }

    twoFactorContract('storage.json', twoFactorContractJson([
        'app_key' => config('app.key'),
        'secret' => $secret,
        'recovery_codes' => $codes,
        'rows' => $rows,
    ]));
});

it('matches the wire contract fixture', function (): void {
    $messages = [];
    foreach ([
        InvalidTwoFactorCodeException::make(),
        TwoFactorAlreadyEnabledException::make(),
        TwoFactorNotPendingException::make(),
        TwoFactorNotPendingException::alreadyEnabled(),
        TwoFactorRateLimitedException::make(42),
        TwoFactorRateLimitedException::make(1),
        InvalidTwoFactorConfigException::window(3),
        InvalidTwoFactorConfigException::secretLength(15),
        InvalidTwoFactorConfigException::secretLengthTooLong(4097, 4096),
        InvalidTwoFactorConfigException::cacheTtl(60, 90),
    ] as $exception) {
        $messages[] = ['error' => class_basename($exception), 'message' => $exception->getMessage()];
    }

    $fake = new TwoFactorFake(app());

    twoFactorContract('wire.json', twoFactorContractJson([
        'methods' => array_map(static fn (TwoFactorMethod $method): string => $method->value, TwoFactorMethod::cases()),
        'verification_results' => [
            json_decode((string) json_encode(VerificationResult::via(TwoFactorMethod::Totp, 7))),
            json_decode((string) json_encode(VerificationResult::via(TwoFactorMethod::RecoveryCode, 0))),
            json_decode((string) json_encode(VerificationResult::failed(3))),
            json_decode((string) json_encode(VerificationResult::failed(5, replayed: true))),
        ],
        'statuses' => [
            json_decode((string) json_encode(new TwoFactorStatus(true, false, 8, CarbonImmutable::createFromTimestamp(1_700_000_000)))),
            json_decode((string) json_encode(new TwoFactorStatus(false, true, 8, null))),
            json_decode((string) json_encode(new TwoFactorStatus(false, false, 0, null))),
        ],
        'setup' => json_decode((string) json_encode(new TwoFactorSetup(
            secret: 'JBSWY3DPEHPK3PXP',
            provisioningUri: 'otpauth://totp/Acme:jane%40acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA1&digits=6&period=30',
            recoveryCodes: ['ABCDE-12345', 'FGHJK-67890'],
            issuer: 'Acme',
        ))),
        'messages' => $messages,
        'fake' => [
            'secret' => $fake->generateSecret(),
            'secret_20' => $fake->generateSecret(20),
            'secret_40' => $fake->generateSecret(40),
            'recovery_codes' => $fake->generateRecoveryCodes(3),
            'recovery_codes_default' => $fake->generateRecoveryCodes(),
            'current_code' => $fake->currentCode('FAKESECRET234567'),
            'uri' => $fake->provisioningUri('FAKESECRET234567', 'jane@acme.io'),
            'uri_with_issuer' => $fake->provisioningUri('FAKESECRET234567', 'jane+1@acme.io', 'Acme Corp'),
        ],
    ]));
});

it('matches the scenario contract fixture', function (): void {
    config([
        'two-factor.recovery_codes.storage' => 'encrypted',
        'two-factor.attempts' => ['max' => 3, 'decay' => 60],
    ]);

    $secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    $start = 1_700_000_000;
    $this->travelTo(Carbon::createFromTimestamp($start));

    $events = [];
    Event::listen([
        TwoFactorEnrolmentStarted::class, TwoFactorConfirmed::class, TwoFactorDisabled::class, RecoveryCodesRegenerated::class,
        RecoveryCodeConsumed::class, TwoFactorRateLimited::class, TwoFactorReplayDetected::class,
        TwoFactorVerificationFailed::class, TwoFactorVerified::class,
    ], static function (object $event) use (&$events): void {
        $payload = ['event' => class_basename($event)];

        foreach (['remaining', 'secondsUntilAvailable', 'timestep', 'method'] as $field) {
            if (property_exists($event, $field)) {
                $value = $event->{$field};
                $payload[$field] = $value instanceof TwoFactorMethod ? $value->value : $value;
            }
        }

        $events[] = $payload;
    });

    // A pending enrolment on a known secret and recovery codes.
    $user = TwoFactorUser::factory()->create();
    TwoFactor::for($user)->start('jane@acme.io', 'Acme');
    $user->setAttribute('two_factor_secret', $secret);
    $user->setAttribute('two_factor_recovery_codes', ['AAAAA-11111', 'BBBBB-22222', 'CCCCC-33333']);
    $user->save();
    $events = [];

    $steps = [];
    $step = function (string $action, ?string $code, callable $run) use (&$events, &$steps, $user, $start): void {
        $events = [];
        $outcome = twoFactorContractOutcome($run);
        $steps[] = [
            'action' => $action,
            'elapsed' => now()->getTimestamp() - $start,
            'code' => $code,
            'outcome' => $outcome instanceof VerificationResult ? json_decode((string) json_encode($outcome)) : $outcome,
            'events' => $events,
            'status' => json_decode((string) json_encode(TwoFactor::for($user->fresh())->status())),
        ];
    };
    $code = static fn (int $offset = 0): string => TwoFactor::currentCode($secret, now()->getTimestamp() + $offset);

    $confirmCode = $code();
    $step('confirm', '000000', static fn () => TwoFactor::for($user)->confirm('000000'));
    $step('confirm', $confirmCode, static fn () => TwoFactor::for($user)->confirm($confirmCode));
    $step('confirm', $confirmCode, static fn () => TwoFactor::for($user)->confirm($confirmCode));
    $step('attempt', $confirmCode, static fn () => TwoFactor::for($user)->attempt($confirmCode));
    $this->travel(30)->seconds();
    $next = $code();
    $step('attempt', $next, static fn () => TwoFactor::for($user)->attempt($next));
    $step('attempt', $confirmCode, static fn () => TwoFactor::for($user)->attempt($confirmCode));
    $later = substr($code(30), 0, 3).' '.substr($code(30), 3);
    $step('attempt', $later, static fn () => TwoFactor::for($user)->attempt($later));
    $step('attempt', '000000', static fn () => TwoFactor::for($user)->attempt('000000'));
    $step('attempt', 'aaaaa11111', static fn () => TwoFactor::for($user)->attempt('aaaaa11111'));
    $this->travel(10)->seconds();
    $step('attempt', 'AAAAA-11111', static fn () => TwoFactor::for($user)->attempt('AAAAA-11111'));
    $this->travel(5)->seconds();
    $step('attempt', '111111', static fn () => TwoFactor::for($user)->attempt('111111'));
    $this->travel(5)->seconds();
    $step('attempt', '222222', static fn () => TwoFactor::for($user)->attempt('222222'));
    $this->travel(10)->seconds();
    $step('attempt', '333333', static fn () => TwoFactor::for($user)->attempt('333333'));
    $valid = $code();
    $step('attempt', $valid, static fn () => TwoFactor::for($user)->attempt($valid));
    $this->travel(45)->seconds();
    $valid = $code();
    $step('attempt', $valid, static fn () => TwoFactor::for($user)->attempt($valid));
    $step('attempt', 'BBBBB-22222', static fn () => TwoFactor::for($user)->attempt('BBBBB-22222'));
    $step('regenerate', null, static fn () => count(TwoFactor::for($user)->recoveryCodes()->regenerate()));
    $step('start', null, static fn () => TwoFactor::for($user)->start());
    $step('disable', null, static fn () => TwoFactor::for($user)->disable());
    $step('attempt', 'CCCCC-33333', static fn () => TwoFactor::for($user)->attempt('CCCCC-33333'));
    $step('confirm', '123456', static fn () => TwoFactor::for($user)->confirm('123456'));

    twoFactorContract('scenario.json', twoFactorContractJson([
        'secret' => $secret,
        'start' => $start,
        'attempts' => ['max' => 3, 'decay' => 60],
        'steps' => $steps,
    ]));
});
