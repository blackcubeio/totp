# totp — Keys

## API

| Method | Signature | Does |
|---|---|---|
| `setKey` | `(string $key, ?string $keyIdentifier = null): static` (`src/Totp.php:337-360`) | stores the key, normalized, under the identifier, or as the common key |
| `generateKey` | `(): string` (`src/Totp.php:427-431`) | 20 random bytes (`random_bytes`) in Base32, no padding: 32 characters. Returned, NOT set. |

## Common key and named keys

- Storage: the common key in `$key` (`src/Totp.php:61`), the named keys in `$keys` (`src/Totp.php:68`).
- Lookup (`getCompositeKey`, `src/Totp.php:441-465`): `$keyIdentifier === null` → the common key; else the key of that identifier. Missing → `InvalidArgumentException`: `Common key not found` or `Key not found for identifier '<id>'`. The common key is never used for a named identifier.
- The settings follow the same identifier: `generate(keyIdentifier: 'login')` uses the key, the window, the step, the length and the algorithm of `'login'`, each falling back to the common setting (not the common key).

## Base32

- Normalization (`normalizeBase32`, `src/Totp.php:571-576`): whitespace removed, upper case, trailing `=` removed. `'jbsw y3dp ehpk 3pxp'` and `'JBSWY3DPEHPK3PXP'` are the same key.
- Check in `setKey` (`src/Totp.php:345-351`): empty after normalization → `<label> cannot be empty`; outside `[A-Z2-7]` → `<label> is not a valid Base32 string`. `<label>` is `Common key` or `Key for identifier '<id>'`.
- Decoding (`decodeBase32`, `src/Totp.php:527-559`): the last bits that do not fill a byte are dropped.

## Derived keys

- With `$derivationParam !== null`, the key bytes become `hash_hmac(algorithm of the identifier, $derivationParam, key, true)` (`src/Totp.php:460-462`); the code is then computed with those bytes.
- A code generated for a parameter validates with that parameter only: one secret serves one code per user, per form, per challenge, with nothing more to store.
- The parameter is any string; the caller chooses and keeps it (user id, form name, challenge salt). An empty string is a parameter, `null` is none.
