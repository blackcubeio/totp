# Installation

## Composer

```bash
composer require blackcube/totp
```

PHP 8.2 or later. No other package at run time: the class runs on `hash_hmac`, `random_bytes` and `pack`.

## The class

```php
use Blackcube\Totp\Totp;
```

- One class, `Totp`. No configuration file, no I/O: a `Totp` holds its keys and settings in memory.
- No framework: the class is built with `new`, or by the container of the application.

## In a Yii application

A container definition builds the `Totp` with the key of the application, read from its environment. The setters
take the key identifier as their last argument:

```php
use Blackcube\Totp\Totp;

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

```bash
composer install
./vendor/bin/codecept build
./vendor/bin/codecept run
```

The tests need no database, no network and no environment variable. Their reference is RFC 6238, Appendix B: 18
codes of eight digits, SHA-1, SHA-256 and SHA-512 at six timestamps, up to the year 2603 — codes not built by the
class under test.

The other tests check the rules: the window, the next step, the named keys, the settings of a key identifier, what
is refused. A reference code is a measurement: it is never edited to make a test pass.

The Node.js port, `@blackcube/totp`, replays the same RFC vectors and codes produced by this class: a red test there
means the two differ.
