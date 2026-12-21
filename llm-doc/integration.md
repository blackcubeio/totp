# totp — Integration

## Split

- Package: one class, `Totp`, that holds its keys and settings in memory. No configuration file, no I/O, no static state.
- Caller: builds the `Totp`, gives it its keys (from its environment or its database), keeps the keys secret, and decides where a code is sent and when it is checked.

## Installation

```bash
composer require blackcube/totp
```

```php
use Blackcube\Totp\Totp;
```

- PHP ^8.2 (`composer.json`). No configuration plugin: the application builds the instance.
- The Composer archive holds the tracked files, `docs/` and `llm-doc/` included, except those export-ignored in `.gitattributes`: `tests/`, `codeception.yml`, `composer.lock` and the dot files.

## Yii container

A definition with setter calls, the key identifier last (as in `blackcube/site`, `config/common/di/lockbot.php`):

```php
$config[Totp::class] = [
    'class' => Totp::class,
    'setKey()' => [
        $appEnvironment->getLockbotTotpKey(),
        'lockbot',
    ],
    'setWindow()' => [
        $appEnvironment->getLockbotTotpWindow(),
        'lockbot',
    ],
    'setStep()' => [
        $appEnvironment->getLockbotTotpStep(),
        'lockbot',
    ],
];
```

## Tests

- Suite: `tests/Unit/TotpCest.php`, Codeception with the `Asserts` module (`tests/Unit.suite.yml`); 60 tests, 533 assertions on 2026-12-21. No database, no network, no environment variable, no mock.
- Run: `composer install`, `./vendor/bin/codecept build`, `./vendor/bin/codecept run`.
- Reference: `rfc6238Provider` — RFC 6238, Appendix B, 18 codes of 8 digits: `sha1`, `sha256`, `sha512` at 59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000. The RFC keys are encoded in the test, not by the class under test.
- The Node.js port replays the same RFC vectors and 9 codes produced by this class (`PHP_VECTORS` of `@blackcube/totp`).

A reference code is a measurement, not an expectation written by hand: never edit one to make a test pass.
