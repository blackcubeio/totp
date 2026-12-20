# totp — Codes

## API

| Method | Signature | Returns / throws |
|---|---|---|
| `generate` | `(?string $derivationParam = null, ?int $timestamp = null, ?string $keyIdentifier = null): string` (`src/Totp.php:371-381`) | the code of the step of `$timestamp` (now when `null`), `length` digits padded with zeros; throws when the key is missing |
| `validate` | `(string $token, ?string $derivationParam = null, ?int $timestamp = null, ?string $keyIdentifier = null): bool` (`src/Totp.php:396-420`) | `true` when `$token` is the code of an accepted step; throws when the key is missing |

`validate` walks the steps `current - window … current + 1` (`src/Totp.php:412`, `FUTURE_STEPS = 1`, `src/Totp.php:56`), never stops at the first match, and compares each candidate with `hash_equals` (`src/Totp.php:414`).

## Settings

| Setting | Default | Valid values | Setter / getter |
|---|---|---|---|
| `window` | 1 | integer ≥ 0 | `setWindow` / `getWindow` (`src/Totp.php:143-177`) |
| `step` | 30 | integer ≥ 1, seconds | `setStep` / `getStep` (`src/Totp.php:187-218`) |
| `length` | 6 | integer 6 … 10 (`MIN_LENGTH`, `MAX_LENGTH`, `src/Totp.php:41-42`) | `setLength` / `getLength` (`src/Totp.php:228-262`) |
| `algorithm` | `'sha1'` | a `hash_hmac_algos()` name whose digest is ≥ 20 bytes (`MIN_DIGEST_BYTES`, `src/Totp.php:49`): `'sha1'`, `'sha256'`, `'sha512'`; `'md5'` throws | `setAlgorithm` / `getAlgorithm` (`src/Totp.php:277-318`) |

- `new Totp(...)` calls the four setters with its arguments (`src/Totp.php:129-132`): the same checks, the same errors.
- `setX($value, $keyIdentifier)` sets the setting of that identifier only; `setX($value)` the common one. Every setter returns `static`.
- `getX($keyIdentifier)` returns the identifier's own setting, else the common one; `getX()` the common one.
- Errors (`InvalidArgumentException`, messages as thrown): `Window cannot be negative, got <v>.`, `Step must be at least one second, got <v>.`, `Length must be between 6 and 10 digits, got <v>.`, `Unknown hash algorithm "<a>".`, `Hash algorithm "<a>" gives <n> bytes, a code needs 20.`

## Validity

- Accepted steps: `window` before, the current one, one after. `window + 2` codes are valid at any time.
- A code lasts from `window × step` to `(window + 1) × step` seconds after its step started.
- Fifteen minutes: `new Totp(window: 1, step: 900)` (15–30 min, 3 codes), `new Totp(window: 3, step: 300)` (15–20 min, 5 codes), `new Totp(window: 30, step: 30)` (15 min–15 min 30, 32 codes).
- `window: 0`: the current step and the next one.

## Computation

`generateTOTP` (`src/Totp.php:497-519`, RFC 4226 section 5.3): HMAC of the counter written on 8 bytes, big endian (`pack('J')`); offset = last nibble of the digest; 4 bytes at the offset, first bit masked; modulo `10 ** length`; padded with zeros. Counter = `floor($timestamp / $step)` (`src/Totp.php:479-486`).

## Differences with the Node.js port

| PHP | Node.js |
|---|---|
| `new Totp(window: 1, step: 300)` | `new Totp({ window: 1, step: 300 })` |
| `generate(keyIdentifier: 'login')` | `generate(null, null, 'login')`: arguments by position |
| `?int $timestamp` | `number \| null`, seconds |
| `InvalidArgumentException` | `Error` |

Same defaults, same checks, same codes.
