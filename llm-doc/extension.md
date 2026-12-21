# totp — Extension

The package does not extend by configuration: it has one class, four settings and the keys. A new behaviour is a change of the class, made here and in the Node.js port together, so that both keep giving the same codes.

## Changing the class

In this order:

1. Change `src/Totp.php` and add the tests of the new case to `tests/Unit/TotpCest.php`.
2. Run `./vendor/bin/codecept run`: the RFC vectors stay green.
3. Take the codes of the new case from this class: they become new entries of `PHP_VECTORS` in the Node.js port (`src/totp.spec.ts` of `@blackcube/totp`), changed the same way.
4. Document it in the page of `docs/` and the part of `llm-doc/` it belongs to, in `README.md` if the table of topics changes, and in `CHANGELOG.md`.

Conventions of the existing code to copy: one exit per method (a result variable, one `return`), explicit comparisons (`=== true`, `=== false`, `!== null`), the key identifier as last argument with `null` by default, a setter that checks then returns `static`, a docblock that states the rule.

## What is internal

Private, hence not reachable:

| Internal | Where |
|---|---|
| `BASE32_ALPHABET`, `MIN_LENGTH`, `MAX_LENGTH`, `MIN_DIGEST_BYTES`, `FUTURE_STEPS` | `src/Totp.php:34-56` |
| `getCompositeKey`, `getCounter`, `generateTOTP` | `src/Totp.php:441-519` |
| `decodeBase32`, `normalizeBase32`, `encodeBase32` | `src/Totp.php:527-607` |

## Not extensible

| Element | Reason |
|---|---|
| steps after the current one | always one (`FUTURE_STEPS`); the window only reaches into the past |
| length | 6 to 10 digits: past ten, the modulus no longer fits a 64-bit integer |
| algorithm | a digest of 20 bytes at least: md5 and the other 128-bit digests are refused |
| key format | Base32 only; no raw bytes, no hexadecimal |
| T0 of RFC 6238 | always 0 (the Unix epoch) |
| storage of the keys | in memory, in the instance; persisting them is the caller's job |
