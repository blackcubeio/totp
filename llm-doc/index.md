# blackcube/totp — LLM index

**Role:** time-based one-time passwords of RFC 6238 for PHP, with named keys and key derivation. One class, `Blackcube\Totp\Totp`, no framework. The Node.js port `@blackcube/totp` gives the same code for the same key, settings and timestamp.

## Package card

| | |
|---|---|
| Package | `blackcube/totp` (`composer.json:2`) |
| Namespace | `Blackcube\Totp\` → `src/` (`composer.json` autoload) |
| Class | `Totp` (`src/Totp.php:29`): `setKey`, `generate`, `validate`, `generateKey`, `setWindow` / `getWindow`, `setStep` / `getStep`, `setLength` / `getLength`, `setAlgorithm` / `getAlgorithm` |
| Constructor | `__construct(int $window = 1, int $step = 30, int $length = 6, string $algorithm = 'sha1')` (`src/Totp.php:123-133`): the common settings |
| Requires | PHP ^8.2; no other package. `composer.json` also declares `ext-mbstring`, which the class does not call. |
| Node.js counterpart | `@blackcube/totp` (npm, GitHub `blackcubeio/nodejs-totp`) |
| License | BSD-3-Clause |

## Rules

- The value first, the key identifier last: every method takes `?string $keyIdentifier = null` as its last argument; `null` means the common key or the common setting.
- The common key is NOT a fallback: an identifier no key was set under throws `Key not found for identifier '<id>'`; no identifier and no common key throws `Common key not found` (`src/Totp.php:441-451`).
- Settings are common unless a key identifier has its own: a getter with an identifier answers its own setting, or the common one (`src/Totp.php:169-177`).
- A mistake throws `InvalidArgumentException` where it is made: a setting out of range in the constructor or the setter (`src/Totp.php:143-302`), a key empty or not Base32 in `setKey` (`src/Totp.php:337-360`). A refused value leaves the previous setting in place.
- Every setter returns `static`: the calls chain.
- Timestamps are in SECONDS (`src/Totp.php:479-486`), as `time()`.
- A code is a string of `length` digits, padded with zeros (`src/Totp.php:518`): compare it as a string, never as an integer.
- Codes must stay identical to the Node.js port: a change of the algorithm is checked against the vectors of RFC 6238 (`tests/totp/TotpTest.php`) and replayed in the port.

## Parts

| File | Content | Read when |
|---|---|---|
| `codes.md` | `generate`, `validate`, the four settings, the window and the next step, how long a code lasts, the differences with the port. | before generating or validating a code, or choosing a step and a window |
| `keys.md` | `setKey`, the common key, named keys, Base32, `generateKey`, derived keys. | before setting a key or deriving one |
| `integration.md` | Installation, a Yii container definition, tests and their reference. | before plugging the package in or running its tests |
| `extension.md` | What is internal, what does not extend, how a change is made. | before changing the class |
