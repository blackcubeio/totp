# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- The tests follow the layout of the other Blackcube packages: Codeception ^5.3, `tests/Unit/TotpCest.php`,
  namespace `Blackcube\Totp\Tests`; the composer configuration sorts the packages and targets PHP 8.2.

## [3.0.0] - 2026-12-20

Breaking: the value comes first and the key identifier last, in every method.

- `setKey(string $key, ?string $keyIdentifier = null)`: the key first; without an identifier, the common key.
- `generate(?string $derivationParam, ?int $timestamp, ?string $keyIdentifier)` and
  `validate(string $token, ?string $derivationParam, ?int $timestamp, ?string $keyIdentifier)`: the identifier last,
  `null` for the common key. The common key is not a fallback: an identifier without a key of its own throws.
- Settings per key identifier: `setWindow`, `setStep`, `setLength`, `setAlgorithm` take an optional identifier; the
  getters `getWindow`, `getStep`, `getLength`, `getAlgorithm` answer the setting of an identifier, or the common one.
- Every setter returns the `Totp`: the calls chain.
- The window reaches into the past only: `window` steps before the current one, and one step after, whatever the
  window. A code lasts from `window × step` to `(window + 1) × step` seconds.
- An algorithm whose digest is shorter than 20 bytes (md5) is refused when it is set.
- PHP 8.2 or later.
- Documentation: `docs/` for developers, `llm-doc/` for LLMs, shipped in the package.

## [2.1.0] - 2026-09-03

- A key is checked when it is set: empty or not Base32 throws. Spaces and padding are accepted.
- `validate` compares in constant time and walks the whole window.
- Default window of one step; a negative window, a length out of 6 to 10 digits and an unknown algorithm throw.
- `generate` and `validate` take a timestamp, in seconds; tested against the vectors of RFC 6238.

## [2.0.0] - 2026-09-03

- Namespace `Blackcube\Totp` (was `blackcube\totp`).
- PHP 8.4 or later.

## [1.0.0] - 2025-08-28

Initial release.
