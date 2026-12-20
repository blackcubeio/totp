<?php

declare(strict_types=1);

/**
 * Totp.php
 *
 * @copyright 2010-2026 Blackcube - Philippe Gaultier
 * @license https://www.blackcube.io/license
 * @link https://www.blackcube.io
 */

namespace Blackcube\Totp;

use InvalidArgumentException;

/**
 * Class Totp
 *
 * TOTP (Time-based One-Time Password) implementation
 *
 * This class provides methods to generate and validate TOTP codes
 * according to RFC 6238 specification.
 *
 * @copyright 2010-2026 Blackcube - Philippe Gaultier
 * @license https://www.blackcube.io/license
 * @link https://www.blackcube.io
 */
class Totp
{
    /**
     * The Base32 alphabet of RFC 4648, without its padding.
     */
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /**
     * RFC 4226 section 5.3 defines the truncation for six to eight digits. Ten
     * is where the modulus still fits a 64-bit integer; past it the code is
     * computed on a float and loses its last digits.
     */
    private const MIN_LENGTH = 6;
    private const MAX_LENGTH = 10;

    /**
     * The truncation of RFC 4226 section 5.3 reads four bytes from an offset of
     * 0 to 15. A digest shorter than 20 bytes (md5 and the other 128-bit ones)
     * does not always hold them.
     */
    private const MIN_DIGEST_BYTES = 20;

    /**
     * The steps accepted AFTER the current one, whatever the window: the code
     * of the next step is what a clock running ahead produces. The window only
     * reaches into the past.
     */
    private const FUTURE_STEPS = 1;

    /**
     * Common key: the one used when no key identifier is given. Null until set
     */
    private ?string $key = null;

    /**
     * Keys of the key identifiers
     *
     * @var array<string, string>
     */
    private array $keys = [];

    /**
     * Windows of the key identifiers that do not use the common one
     *
     * @var array<string, int>
     */
    private array $windows = [];

    /**
     * Steps of the key identifiers that do not use the common one
     *
     * @var array<string, int>
     */
    private array $steps = [];

    /**
     * Lengths of the key identifiers that do not use the common one
     *
     * @var array<string, int>
     */
    private array $lengths = [];

    /**
     * Hash algorithms of the key identifiers that do not use the common one
     *
     * @var array<string, string>
     */
    private array $algorithms = [];

    /**
     * Constructor
     *
     * The four settings given here are the COMMON ones: every key identifier
     * uses them, unless a setter gave it its own - setWindow(10, 'login')
     * changes the window of 'login' and of nothing else. A getter called with
     * a key identifier answers its own setting, or the common one; called with
     * none, the common one.
     *
     * The window is the number of PAST steps accepted with the current one. A
     * code stays valid from window x step to (window + 1) x step seconds,
     * depending on where in its step it was generated. One step ahead is
     * accepted too, never more, for a clock running ahead: window + 2 codes
     * are valid at any time.
     *
     * A code that has to stay valid longer is a longer step or a wider window.
     * Fifteen minutes is step 900 and window 1 (15 to 30 minutes, three codes)
     * or step 30 and window 30 (15 minutes to 15 minutes 30, thirty-two codes).
     *
     * @param int $window Common window: past steps accepted with the current one
     * @param int $step Common time interval in seconds (30s by default)
     * @param int $length Common TOTP code length (6 digits by default)
     * @param string $algorithm Common hash algorithm ('sha1' by default)
     * @throws InvalidArgumentException When a setting is out of range
     */
    public function __construct(
        private int $window = 1,
        private int $step = 30,
        private int $length = 6,
        private string $algorithm = 'sha1'
    ) {
        $this->setWindow($window);
        $this->setStep($step);
        $this->setLength($length);
        $this->setAlgorithm($algorithm);
    }

    /**
     * Set the time window for validation
     *
     * @param int $window Number of past time steps accepted with the current one
     * @param string|null $keyIdentifier Key identifier the window is for, null for the common window
     * @return static
     * @throws InvalidArgumentException When the window is negative
     */
    public function setWindow(int $window, ?string $keyIdentifier = null): static
    {
        if ($window < 0) {
            // A negative window leaves the current step out of the validation
            // loop: validate() would answer false to the tokens it has just
            // produced, and lock the account without saying a word.
            throw new InvalidArgumentException(
                sprintf('Window cannot be negative, got %d.', $window)
            );
        }

        if ($keyIdentifier === null) {
            $this->window = $window;
        } else {
            $this->windows[$keyIdentifier] = $window;
        }

        return $this;
    }

    /**
     * Get the time window for validation
     *
     * @param string|null $keyIdentifier Key identifier, null for the common window
     * @return int Window of the key identifier, the common one when it has none of its own
     */
    public function getWindow(?string $keyIdentifier = null): int
    {
        $window = $this->window;
        if ($keyIdentifier !== null && isset($this->windows[$keyIdentifier]) === true) {
            $window = $this->windows[$keyIdentifier];
        }

        return $window;
    }

    /**
     * Set the time step interval
     *
     * @param int $step Time interval in seconds
     * @param string|null $keyIdentifier Key identifier the step is for, null for the common step
     * @return static
     * @throws InvalidArgumentException When the step is below one second
     */
    public function setStep(int $step, ?string $keyIdentifier = null): static
    {
        if ($step < 1) {
            throw new InvalidArgumentException(
                sprintf('Step must be at least one second, got %d.', $step)
            );
        }

        if ($keyIdentifier === null) {
            $this->step = $step;
        } else {
            $this->steps[$keyIdentifier] = $step;
        }

        return $this;
    }

    /**
     * Get the time step interval
     *
     * @param string|null $keyIdentifier Key identifier, null for the common step
     * @return int Step of the key identifier, the common one when it has none of its own
     */
    public function getStep(?string $keyIdentifier = null): int
    {
        $step = $this->step;
        if ($keyIdentifier !== null && isset($this->steps[$keyIdentifier]) === true) {
            $step = $this->steps[$keyIdentifier];
        }

        return $step;
    }

    /**
     * Set the length of generated TOTP codes
     *
     * @param int $length Number of digits in the TOTP code
     * @param string|null $keyIdentifier Key identifier the length is for, null for the common length
     * @return static
     * @throws InvalidArgumentException When the length is out of the usable range
     */
    public function setLength(int $length, ?string $keyIdentifier = null): static
    {
        if ($length < self::MIN_LENGTH || $length > self::MAX_LENGTH) {
            throw new InvalidArgumentException(sprintf(
                'Length must be between %d and %d digits, got %d.',
                self::MIN_LENGTH,
                self::MAX_LENGTH,
                $length
            ));
        }

        if ($keyIdentifier === null) {
            $this->length = $length;
        } else {
            $this->lengths[$keyIdentifier] = $length;
        }

        return $this;
    }

    /**
     * Get the length of generated TOTP codes
     *
     * @param string|null $keyIdentifier Key identifier, null for the common length
     * @return int Length of the key identifier, the common one when it has none of its own
     */
    public function getLength(?string $keyIdentifier = null): int
    {
        $length = $this->length;
        if ($keyIdentifier !== null && isset($this->lengths[$keyIdentifier]) === true) {
            $length = $this->lengths[$keyIdentifier];
        }

        return $length;
    }

    /**
     * Set the hash algorithm
     *
     * The algorithm is tried HERE rather than when a code is computed. md5 used
     * to be accepted: its digest is 16 bytes, and when the offset of the
     * truncation fell past the twelfth one the code was computed with bytes that
     * are not there - a warning, and a wrong code.
     *
     * @param string $algorithm Hash algorithm (e.g., 'sha1', 'sha256', 'sha512')
     * @param string|null $keyIdentifier Key identifier the algorithm is for, null for the common algorithm
     * @return static
     * @throws InvalidArgumentException When the algorithm is unknown, or its digest too short for a code
     */
    public function setAlgorithm(string $algorithm, ?string $keyIdentifier = null): static
    {
        if (in_array($algorithm, hash_hmac_algos(), true) === false) {
            throw new InvalidArgumentException(
                sprintf('Unknown hash algorithm "%s".', $algorithm)
            );
        }

        $digestBytes = strlen(hash_hmac($algorithm, '', '', true));
        if ($digestBytes < self::MIN_DIGEST_BYTES) {
            throw new InvalidArgumentException(sprintf(
                'Hash algorithm "%s" gives %d bytes, a code needs %d.',
                $algorithm,
                $digestBytes,
                self::MIN_DIGEST_BYTES
            ));
        }

        if ($keyIdentifier === null) {
            $this->algorithm = $algorithm;
        } else {
            $this->algorithms[$keyIdentifier] = $algorithm;
        }

        return $this;
    }

    /**
     * Get the hash algorithm
     *
     * @param string|null $keyIdentifier Key identifier, null for the common algorithm
     * @return string Algorithm of the key identifier, the common one when it has none of its own
     */
    public function getAlgorithm(?string $keyIdentifier = null): string
    {
        $algorithm = $this->algorithm;
        if ($keyIdentifier !== null && isset($this->algorithms[$keyIdentifier]) === true) {
            $algorithm = $this->algorithms[$keyIdentifier];
        }

        return $algorithm;
    }

    /**
     * Set the common key, or the key of an identifier
     *
     * The key is checked HERE rather than when it is used. A key that holds no
     * Base32 character at all used to decode to zero byte, and two accounts
     * carrying such a key produced the SAME code - the empty key. The mistake
     * has to surface where it is made.
     *
     * The common key is the one generate() and validate() use when they are
     * given no identifier. It is NOT a fallback: an identifier that has no key
     * of its own throws, it never borrows the common one.
     *
     * @param string $key Base32 encoded key
     * @param string|null $keyIdentifier Key identifier the key is for, null for the common key
     * @return static
     * @throws InvalidArgumentException When the key is empty or not Base32
     */
    public function setKey(string $key, ?string $keyIdentifier = null): static
    {
        $normalized = $this->normalizeBase32($key);
        $keyLabel = 'Common key';
        if ($keyIdentifier !== null) {
            $keyLabel = sprintf("Key for identifier '%s'", $keyIdentifier);
        }

        if ($normalized === '') {
            throw new InvalidArgumentException($keyLabel . ' cannot be empty');
        }

        if (preg_match('/^[A-Z2-7]+$/', $normalized) !== 1) {
            throw new InvalidArgumentException($keyLabel . ' is not a valid Base32 string');
        }

        if ($keyIdentifier === null) {
            $this->key = $normalized;
        } else {
            $this->keys[$keyIdentifier] = $normalized;
        }

        return $this;
    }

    /**
     * Generate a TOTP code
     *
     * @param string|null $derivationParam Optional parameter for key derivation
     * @param int|null $timestamp Optional Unix timestamp in seconds
     * @param string|null $keyIdentifier Key identifier to use for generation, null for the common key
     * @return string Generated TOTP code
     * @throws InvalidArgumentException When the identifier has no key, or when no common key is set
     */
    public function generate(
        ?string $derivationParam = null,
        ?int $timestamp = null,
        ?string $keyIdentifier = null
    ): string {
        $algorithm = $this->getAlgorithm($keyIdentifier);
        $key = $this->getCompositeKey($keyIdentifier, $derivationParam);
        $counter = $this->getCounter($timestamp, $this->getStep($keyIdentifier));

        return $this->generateTOTP($key, $counter, $this->getLength($keyIdentifier), $algorithm);
    }

    /**
     * Validate a TOTP token
     *
     * The token is accepted when it is the code of the current step, of one of
     * the `window` steps before it, or of the step after it.
     *
     * @param string $token TOTP token to validate
     * @param string|null $derivationParam Optional parameter for key derivation
     * @param int|null $timestamp Optional Unix timestamp in seconds
     * @param string|null $keyIdentifier Key identifier to use for validation, null for the common key
     * @return bool True if token is valid, false otherwise
     * @throws InvalidArgumentException When the identifier has no key, or when no common key is set
     */
    public function validate(
        string $token,
        ?string $derivationParam = null,
        ?int $timestamp = null,
        ?string $keyIdentifier = null
    ): bool {
        $algorithm = $this->getAlgorithm($keyIdentifier);
        $length = $this->getLength($keyIdentifier);
        $window = $this->getWindow($keyIdentifier);
        $key = $this->getCompositeKey($keyIdentifier, $derivationParam);
        $currentCounter = $this->getCounter($timestamp, $this->getStep($keyIdentifier));
        $valid = false;

        // Every accepted step is walked even once a match is found, and each
        // candidate is compared with hash_equals: neither the answer nor the
        // time taken to reach it tells which step the token sat in.
        for ($stepOffset = -$window; $stepOffset <= self::FUTURE_STEPS; $stepOffset++) {
            $candidate = $this->generateTOTP($key, $currentCounter + $stepOffset, $length, $algorithm);
            if (hash_equals($candidate, $token) === true) {
                $valid = true;
            }
        }

        return $valid;
    }

    /**
     * Generate a random Base32 encoded key
     *
     * @return string Base32 encoded random key (160 bits)
     */
    public function generateKey(): string
    {
        $buffer = random_bytes(20); // 160 bits
        return $this->encodeBase32($buffer);
    }

    /**
     * Get the composite key for TOTP generation
     *
     * @param string|null $keyIdentifier Key identifier, null for the common key
     * @param string|null $derivationParam Optional derivation parameter
     * @return string Binary key data
     * @throws InvalidArgumentException When the identifier has no key, or when no common key is set
     */
    private function getCompositeKey(?string $keyIdentifier, ?string $derivationParam = null): string
    {
        if ($keyIdentifier === null && $this->key === null) {
            throw new InvalidArgumentException('Common key not found');
        }

        if ($keyIdentifier !== null && isset($this->keys[$keyIdentifier]) === false) {
            throw new InvalidArgumentException(
                sprintf("Key not found for identifier '%s'", $keyIdentifier)
            );
        }

        $encodedKey = $this->key;
        if ($keyIdentifier !== null) {
            $encodedKey = $this->keys[$keyIdentifier];
        }

        $key = $this->decodeBase32($encodedKey);

        if ($derivationParam !== null) {
            $key = hash_hmac($this->getAlgorithm($keyIdentifier), $derivationParam, $key, true);
        }

        return $key;
    }

    /**
     * Get the current time counter
     *
     * The timestamp is in SECONDS, like time(). It used to be carried in
     * milliseconds - a leftover of a port from JavaScript, where Date.now()
     * answers in milliseconds - which made the parameter a trap for any PHP
     * caller. Nothing outside this class ever passed it.
     *
     * @param int|null $timestamp Optional Unix timestamp in seconds
     * @param int $step Time interval in seconds of the key identifier
     * @return int Time counter based on step interval
     */
    private function getCounter(?int $timestamp, int $step): int
    {
        if ($timestamp === null) {
            $timestamp = time();
        }

        return (int) floor($timestamp / $step);
    }

    /**
     * Generate TOTP using HMAC-based algorithm
     *
     * @param string $key Binary key data
     * @param int $counter Time counter
     * @param int $digits Number of digits in output
     * @param string $algorithm Hash algorithm of the key identifier
     * @return string TOTP code padded with leading zeros
     */
    private function generateTOTP(string $key, int $counter, int $digits, string $algorithm): string
    {
        // Convert counter to bytes (big endian 8 bytes)
        $counterBuffer = pack('J', $counter);

        // Calculate HMAC hash
        $hmacResult = hash_hmac($algorithm, $counterBuffer, $key, true);

        // Extract value based on the last nibble
        $offset = ord($hmacResult[strlen($hmacResult) - 1]) & 0xf;

        // Extract 4 bytes from offset and mask MSB
        $code = ((ord($hmacResult[$offset]) & 0x7f) << 24) |
                ((ord($hmacResult[$offset + 1]) & 0xff) << 16) |
                ((ord($hmacResult[$offset + 2]) & 0xff) << 8) |
                (ord($hmacResult[$offset + 3]) & 0xff);

        // Convert to code of specified length
        $code = $code % (10 ** $digits);

        // Add leading zeros if necessary
        return str_pad((string)$code, $digits, '0', STR_PAD_LEFT);
    }

    /**
     * Decode Base32 encoded string to binary data
     *
     * @param string $encoded Base32 encoded string
     * @return string Binary data
     */
    private function decodeBase32(string $encoded): string
    {
        $normalized = $this->normalizeBase32($encoded);
        $bits = 0;
        $value = 0;
        $result = [];

        for ($i = 0; $i < strlen($normalized); $i++) {
            $charValue = strpos(self::BASE32_ALPHABET, $normalized[$i]);

            if ($charValue === false) {
                // Skipping the character would silently change the key:
                // 'JBSWY3DP!!!EHPK3PXP' decoded to the same bytes as
                // 'JBSWY3DPEHPK3PXP', and a key of nothing but invalid
                // characters decoded to nothing at all.
                throw new InvalidArgumentException(sprintf(
                    'Invalid Base32 character "%s" at offset %d.',
                    $normalized[$i],
                    $i
                ));
            }

            $value = ($value << 5) | $charValue;
            $bits += 5;

            if ($bits >= 8) {
                $result[] = ($value >> ($bits - 8)) & 0xff;
                $bits -= 8;
            }
        }

        return pack('C*', ...$result);
    }

    /**
     * Bring a Base32 string to its canonical form
     *
     * Spaces are what an authenticator app shows to make a key readable, and
     * '=' is the padding of RFC 4648: both are dropped rather than refused.
     * What remains has to belong to the alphabet.
     *
     * @param string $encoded Base32 string, as typed or as displayed
     * @return string Uppercase, unspaced, unpadded
     */
    private function normalizeBase32(string $encoded): string
    {
        $normalized = (string) preg_replace('/\s+/', '', $encoded);

        return rtrim(strtoupper($normalized), '=');
    }

    /**
     * Encode binary data to Base32 string
     *
     * @param string $buffer Binary data
     * @return string Base32 encoded string
     */
    private function encodeBase32(string $buffer): string
    {
        $base32Chars = self::BASE32_ALPHABET;
        $result = '';
        $bits = 0;
        $value = 0;

        for ($i = 0; $i < strlen($buffer); $i++) {
            $value = ($value << 8) | ord($buffer[$i]);
            $bits += 8;

            while ($bits >= 5) {
                $result .= $base32Chars[($value >> ($bits - 5)) & 31];
                $bits -= 5;
            }
        }

        // Handle remaining bits if needed
        if ($bits > 0) {
            $result .= $base32Chars[($value << (5 - $bits)) & 31];
        }

        return $result;
    }
}
