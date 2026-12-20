# Codes

## Generating and validating

```php
$totp = (new Totp())->setKey('JBSWY3DPEHPK3PXP');

$code = $totp->generate();                          // the code of the current step
$totp->validate($code);                             // true
$totp->generate(timestamp: 1800000000);             // the code at a timestamp, in SECONDS
$totp->validate($code, timestamp: 1800000000);
```

| Method | Returns |
|---|---|
| `generate(?string $derivationParam = null, ?int $timestamp = null, ?string $keyIdentifier = null): string` | the code of the key, now or at a timestamp in seconds, as a string of digits padded with zeros |
| `validate(string $token, ?string $derivationParam = null, ?int $timestamp = null, ?string $keyIdentifier = null): bool` | `true` when the token is the code of an accepted step |

`validate` walks every accepted step even once a match is found, and compares each candidate with `hash_equals`:
neither the answer nor the time it takes tells which step the token sat in.

The derivation parameter and the key identifier are described in [keys.md](keys.md).

## Settings

| Argument | Default | |
|---|---|---|
| `window` | `1` | the past steps accepted with the current one when a code is validated; zero or more |
| `step` | `30` | the time a code lasts, in seconds; one or more |
| `length` | `6` | the number of digits of a code, 6 to 10 |
| `algorithm` | `'sha1'` | the hash algorithm, as `hash_hmac_algos()` names it: `'sha1'`, `'sha256'`, `'sha512'` |

The arguments of the constructor are the common settings: every key identifier uses them, unless a setter gave it
its own.

```php
$totp = new Totp(window: 1);           // common window

$totp->setWindow(30, 'captcha');       // window of 'captcha' only
$totp->setWindow(2);                   // common window

$totp->getWindow('captcha');           // 30
$totp->getWindow('login');             // 2, the common one
$totp->getWindow();                    // 2, the common one
```

| Method | |
|---|---|
| `setWindow`, `setStep`, `setLength`, `setAlgorithm` `($value, ?string $keyIdentifier = null): static` | the setting of one key identifier, or the common one; returns the `Totp` |
| `getWindow`, `getStep`, `getLength`, `getAlgorithm` `(?string $keyIdentifier = null)` | the setting of a key identifier, the common one when it has none of its own or when none is given |

A setting out of range throws an `InvalidArgumentException`, in the constructor as in the setter, and the `Totp`
keeps the setting it had. An algorithm is tried when it is set: a name `hash_hmac_algos()` does not list throws, and
so does an algorithm whose digest is shorter than 20 bytes (md5), whose bytes the truncation of RFC 4226 cannot
always read.

## How long a code lasts

A code is accepted if it is the code of the current step, of one of the `window` steps before it, or of the step
after it. The step after is for a clock running ahead: one, never more, whatever the window.

A code stays valid from `window × step` to `(window + 1) × step` seconds, depending on where in its step it was
generated, and `window + 2` codes are valid at any time. A code that has to stay valid longer is a longer step or a
wider window. For fifteen minutes:

| Settings | A code is accepted for | Codes valid at any time |
|---|---|---|
| `new Totp(window: 1, step: 900)` | 15 to 30 minutes | 3 |
| `new Totp(window: 3, step: 300)` | 15 to 20 minutes | 5 |
| `new Totp(window: 30, step: 30)` | 15 minutes to 15 minutes 30 | 32 |

With `window: 0`, the current step and the next one are accepted: a code lasts from zero to one step.

## Differences with the Node.js port

- The settings are named arguments (`new Totp(step: 300)`), where the port takes an object (`new Totp({ step: 300 })`).
- The key identifier can be named (`generate(keyIdentifier: 'login')`), where the port gives it by position
  (`generate(null, null, 'login')`).
- A refused value throws an `InvalidArgumentException`, where the port throws an `Error`.

The codes are the same: the counter is written on eight bytes by `pack('J')`, and the port writes it the same way.
