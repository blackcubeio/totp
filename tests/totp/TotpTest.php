<?php

use Blackcube\Totp\Totp;

class TotpTest extends \Codeception\Test\Unit
{
    /**
     * @var \tests\TotpTester
     */
    protected $tester;

    private Totp $totp;

    protected function _before()
    {
        $this->totp = new Totp();
    }

    protected function _after()
    {
    }

    public function testConstructorDefaults()
    {
        $totp = new Totp();
        $this->assertEquals(6, $totp->getLength());
    }

    public function testConstructorWithCustomValues()
    {
        $totp = new Totp(window: 5, step: 60, length: 8, algorithm: 'sha256');
        $this->assertEquals(8, $totp->getLength());
    }

    public function testSetAndGetLength()
    {
        $this->totp->setLength(8);
        $this->assertEquals(8, $this->totp->getLength());
    }

    public function testSetKey()
    {
        $key = 'JBSWY3DPEHPK3PXP';
        $this->totp->setKey($key, 'test');

        // Should not throw exception
        $this->assertTrue(true);
    }

    public function testSetKeyThrowsExceptionForEmptyKey()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("Key for identifier 'test' cannot be empty");

        $this->totp->setKey('', 'test');
    }

    public function testGenerateKey()
    {
        $key = $this->totp->generateKey();

        $this->assertIsString($key);
        $this->assertGreaterThan(0, strlen($key));
        $this->assertMatchesRegularExpression('/^[A-Z2-7]+$/', $key); // Base32 pattern
    }

    public function testGenerate()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');
        $token = $this->totp->generate(keyIdentifier: 'test');

        $this->assertIsString($token);
        $this->assertEquals(6, strlen($token)); // Default length
        $this->assertMatchesRegularExpression('/^\d{6}$/', $token);
    }

    public function testGenerateThrowsExceptionForUnknownKey()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("Key not found for identifier 'unknown'");

        $this->totp->generate(keyIdentifier: 'unknown');
    }

    public function testValidate()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');
        $token = $this->totp->generate(keyIdentifier: 'test');

        // Should validate the token we just generated
        $this->assertTrue($this->totp->validate($token, keyIdentifier: 'test'));
    }

    public function testValidateReturnsFalseForInvalidToken()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $this->assertFalse($this->totp->validate('000000', keyIdentifier: 'test'));
    }

    public function testValidateThrowsExceptionForUnknownKey()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("Key not found for identifier 'unknown'");

        $this->totp->validate('123456', keyIdentifier: 'unknown');
    }

    public function testGenerateWithDerivationParam()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $token1 = $this->totp->generate('param1', keyIdentifier: 'test');
        $token2 = $this->totp->generate('param2', keyIdentifier: 'test');

        // Different derivation params should produce different tokens
        $this->assertNotEquals($token1, $token2);
    }

    public function testValidateWithDerivationParam()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $token = $this->totp->generate('param1', keyIdentifier: 'test');

        // Should validate with same derivation param
        $this->assertTrue($this->totp->validate($token, 'param1', keyIdentifier: 'test'));

        // Should not validate with different derivation param
        $this->assertFalse($this->totp->validate($token, 'param2', keyIdentifier: 'test'));
    }

    public function testSetWindow()
    {
        $this->totp->setWindow(2);
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $token = $this->totp->generate(keyIdentifier: 'test');
        $this->assertTrue($this->totp->validate($token, keyIdentifier: 'test'));
    }

    public function testSetStep()
    {
        $this->totp->setStep(60);
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $token = $this->totp->generate(keyIdentifier: 'test');
        $this->assertTrue($this->totp->validate($token, keyIdentifier: 'test'));
    }

    public function testSetAlgorithm()
    {
        $this->totp->setAlgorithm('sha256');
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $token = $this->totp->generate(keyIdentifier: 'test');
        $this->assertTrue($this->totp->validate($token, keyIdentifier: 'test'));
    }

    public function testDifferentLengths()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        // Six is the floor of RFC 4226 section 5.3, ten the ceiling where the
        // modulus still fits a 64-bit integer.
        $lengths = [
            6,
            8,
            10,
        ];

        foreach ($lengths as $length) {
            $this->totp->setLength($length);
            $token = $this->totp->generate(keyIdentifier: 'test');

            $this->assertEquals($length, strlen($token));
            $this->assertTrue($this->totp->validate($token, keyIdentifier: 'test'));
        }
    }

    public function testEncodeBase32WithRemainingBits()
    {
        // Test the remaining bits handling in encodeBase32 method
        // Use reflection to access the private method
        $reflection = new \ReflectionClass($this->totp);
        $method = $reflection->getMethod('encodeBase32');
        $method->setAccessible(true);

        // Create a buffer that will result in remaining bits
        // 1 byte = 8 bits, which leaves 3 bits after first 5-bit extraction
        $buffer = pack('C', 0xFF); // Single byte: 11111111

        $result = $method->invoke($this->totp, $buffer);

        // Should encode the byte and handle the remaining 3 bits
        $this->assertIsString($result);
        $this->assertGreaterThan(0, strlen($result));

        // Test with different buffer sizes to ensure remaining bits are handled
        $buffer2 = pack('CC', 0xFF, 0xFF); // 2 bytes: 16 bits, leaves 1 bit
        $result2 = $method->invoke($this->totp, $buffer2);

        $this->assertIsString($result2);
        $this->assertGreaterThan(strlen($result), strlen($result2));
    }

    /**
     * The reference vectors of RFC 6238, Appendix B.
     *
     * Checking that validate() accepts what generate() produced proves only
     * that the class agrees with itself. These vectors are what proves it
     * agrees with everyone else — an authenticator app included.
     *
     * @return array<string, array{string, string, int, string}>
     */
    public static function rfc6238Provider(): array
    {
        // The RFC states its keys in ASCII, and a longer one per algorithm.
        // They are encoded here rather than read from the class under test:
        // a fixture built by the code it checks proves nothing.
        $keys = [
            'sha1' => self::toBase32('12345678901234567890'),
            'sha256' => self::toBase32('12345678901234567890123456789012'),
            'sha512' => self::toBase32('1234567890123456789012345678901234567890123456789012345678901234'),
        ];

        $vectors = [
            'sha1' => [
                59 => '94287082',
                1111111109 => '07081804',
                1111111111 => '14050471',
                1234567890 => '89005924',
                2000000000 => '69279037',
                20000000000 => '65353130',
            ],
            'sha256' => [
                59 => '46119246',
                1111111109 => '68084774',
                1111111111 => '67062674',
                1234567890 => '91819424',
                2000000000 => '90698825',
                20000000000 => '77737706',
            ],
            'sha512' => [
                59 => '90693936',
                1111111109 => '25091201',
                1111111111 => '99943326',
                1234567890 => '93441116',
                2000000000 => '38618901',
                20000000000 => '47863826',
            ],
        ];

        $cases = [];
        foreach ($vectors as $algorithm => $expectations) {
            foreach ($expectations as $timestamp => $expected) {
                $cases[$algorithm . ' t=' . $timestamp] = [
                    $algorithm,
                    $keys[$algorithm],
                    $timestamp,
                    $expected,
                ];
            }
        }

        return $cases;
    }

    /**
     * @dataProvider rfc6238Provider
     */
    public function testMatchesTheReferenceVectorsOfRfc6238(
        string $algorithm,
        string $key,
        int $timestamp,
        string $expected
    ) {
        $totp = new Totp(window: 0, step: 30, length: 8, algorithm: $algorithm);
        $totp->setKey($key, 'rfc');

        $this->assertEquals($expected, $totp->generate(null, $timestamp, 'rfc'));
        $this->assertTrue($totp->validate($expected, null, $timestamp, 'rfc'));
    }

    public function testWindowDefaultsToOneStep()
    {
        $window = (new \ReflectionClass(Totp::class))
            ->getConstructor()
            ->getParameters()[0]
            ->getDefaultValue();

        // RFC 6238 section 5.2: one step of tolerance, not ten.
        $this->assertEquals(1, $window);
    }

    public function testSetKeyRejectsAKeyWithoutAnyBase32Character()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("Key for identifier 'test' is not a valid Base32 string");

        // Such a key used to decode to zero byte, and every account holding
        // one produced the very same code.
        $this->totp->setKey('!!!!', 'test');
    }

    public function testSetKeyRejectsAKeyWithStrayCharacters()
    {
        $this->expectException(\InvalidArgumentException::class);

        // This one used to decode exactly like 'JBSWY3DPEHPK3PXP'.
        $this->totp->setKey('JBSWY3DP!!!EHPK3PXP', 'test');
    }

    public function testSetKeyAcceptsSpacesAndPadding()
    {
        // What an authenticator app displays, and the padding of RFC 4648.
        $this->totp->setKey('jbsw y3dp ehpk 3pxp=', 'spaced');
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'plain');

        $this->assertEquals(
            $this->totp->generate(keyIdentifier: 'plain'),
            $this->totp->generate(keyIdentifier: 'spaced')
        );
    }

    public function testSetWindowRejectsANegativeWindow()
    {
        $this->expectException(\InvalidArgumentException::class);

        // A negative window leaves the current step out of the validation
        // loop: validate() would answer false to the tokens it has just made.
        $this->totp->setWindow(-1);
    }

    public function testWindowReachesIntoThePastAndOneStepAhead()
    {
        // Window 3: the current step, the three before it, and the next one -
        // five codes. A symmetric window would have accepted seven.
        $totp = new Totp(window: 3, step: 30);
        $totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $issuedAt = 1800000000;
        $code = $totp->generate(null, $issuedAt, 'test');

        // The code gets older: accepted for three more steps, then refused.
        $this->assertTrue($totp->validate($code, null, $issuedAt, 'test'));
        $this->assertTrue($totp->validate($code, null, $issuedAt + 90, 'test'));
        $this->assertFalse($totp->validate($code, null, $issuedAt + 120, 'test'));

        // The code comes from a clock running ahead: one step, never two.
        $this->assertTrue($totp->validate($code, null, $issuedAt - 30, 'test'));
        $this->assertFalse($totp->validate($code, null, $issuedAt - 60, 'test'));
    }

    public function testWindowOfZeroAcceptsTheCurrentStepAndTheNextOne()
    {
        $totp = new Totp(window: 0, step: 30);
        $totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $issuedAt = 1800000000;
        $code = $totp->generate(null, $issuedAt, 'test');

        $this->assertTrue($totp->validate($code, null, $issuedAt, 'test'));
        $this->assertTrue($totp->validate($code, null, $issuedAt - 30, 'test'));
        $this->assertFalse($totp->validate($code, null, $issuedAt + 30, 'test'));
        $this->assertFalse($totp->validate($code, null, $issuedAt - 60, 'test'));
    }

    public function testAFifteenMinuteCodeEndsWithinOneStep()
    {
        // Window 30 over a thirty-second step: fifteen minutes guaranteed, and
        // the end is never more than one step late.
        $totp = new Totp(window: 30, step: 30);
        $totp->setKey('JBSWY3DPEHPK3PXP', 'test');

        $issuedAt = 1800000000;
        $code = $totp->generate(null, $issuedAt, 'test');

        $this->assertTrue($totp->validate($code, null, $issuedAt + 900, 'test'));
        $this->assertTrue($totp->validate($code, null, $issuedAt + 929, 'test'));
        $this->assertFalse($totp->validate($code, null, $issuedAt + 930, 'test'));
    }

    public function testSetLengthRejectsALengthOutOfRange()
    {
        $this->expectException(\InvalidArgumentException::class);

        // Ten digits is the ceiling: eleven overflows into float arithmetic.
        $this->totp->setLength(20);
    }

    public function testSetStepRejectsAStepBelowOneSecond()
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->totp->setStep(0);
    }

    public function testSetAlgorithmRejectsAnUnknownAlgorithm()
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->totp->setAlgorithm('nawak');
    }

    public function testSetAlgorithmRejectsADigestTooShortForACode()
    {
        // The truncation reads four bytes from an offset of 0 to 15: with a
        // digest of 16 bytes, md5 computed some codes with bytes that are not
        // there. Every 128-bit algorithm PHP can key is refused.
        $shortAlgorithms = [
            'md2',
            'md4',
            'md5',
            'ripemd128',
            'tiger128,3',
            'haval128,3',
        ];

        foreach ($shortAlgorithms as $shortAlgorithm) {
            try {
                $this->totp->setAlgorithm($shortAlgorithm);
                $this->fail($shortAlgorithm . ' was accepted');
            } catch (\InvalidArgumentException $e) {
                $this->assertEquals(
                    'Hash algorithm "' . $shortAlgorithm . '" gives 16 bytes, a code needs 20.',
                    $e->getMessage()
                );
            }
        }
    }

    public function testConstructorRejectsADigestTooShortForACode()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Hash algorithm "md5" gives 16 bytes, a code needs 20.');

        new Totp(algorithm: 'md5');
    }

    public function testSetAlgorithmAcceptsTheShortestDigestACodeCanBeReadIn()
    {
        // Twenty bytes is the floor: sha1, the algorithm of RFC 6238, has it.
        $twentyByteAlgorithms = [
            'sha1',
            'ripemd160',
        ];

        foreach ($twentyByteAlgorithms as $twentyByteAlgorithm) {
            $this->totp->setAlgorithm($twentyByteAlgorithm);
            $this->totp->setKey('JBSWY3DPEHPK3PXP', 'test');

            for ($stepIndex = 0; $stepIndex < 200; $stepIndex++) {
                $timestamp = 1800000000 + $stepIndex * 30;
                $token = $this->totp->generate(null, $timestamp, 'test');

                $this->assertMatchesRegularExpression('/^\d{6}$/', $token);
            }
        }
    }

    public function testAGetterAnswersTheCommonSettingUnlessTheKeyHasItsOwn()
    {
        $totp = new Totp(window: 1, step: 30, length: 6, algorithm: 'sha1');
        $totp->setWindow(30, 'captcha');
        $totp->setStep(60, 'captcha');
        $totp->setLength(8, 'captcha');
        $totp->setAlgorithm('sha256', 'captcha');

        $this->assertSame(30, $totp->getWindow('captcha'));
        $this->assertSame(60, $totp->getStep('captcha'));
        $this->assertSame(8, $totp->getLength('captcha'));
        $this->assertSame('sha256', $totp->getAlgorithm('captcha'));

        // A key identifier with nothing of its own, and no key identifier.
        $this->assertSame(1, $totp->getWindow('login'));
        $this->assertSame(30, $totp->getStep('login'));
        $this->assertSame(6, $totp->getLength('login'));
        $this->assertSame('sha1', $totp->getAlgorithm('login'));
        $this->assertSame(1, $totp->getWindow());
        $this->assertSame(30, $totp->getStep());
        $this->assertSame(6, $totp->getLength());
        $this->assertSame('sha1', $totp->getAlgorithm());
    }

    public function testSettingTheCommonValueLeavesTheOneOfAKeyAlone()
    {
        $totp = new Totp();
        $totp->setWindow(30, 'captcha');
        $totp->setWindow(5);

        $this->assertSame(5, $totp->getWindow());
        $this->assertSame(5, $totp->getWindow('login'));
        $this->assertSame(30, $totp->getWindow('captcha'));
    }

    public function testACodeIsComputedAndValidatedWithTheSettingsOfItsKey()
    {
        // The same key under two identifiers: 'plain' keeps the common
        // settings, 'tuned' has its own. Two other Totp, built with these
        // settings as their common ones, say what each code has to be.
        $totp = new Totp();
        $totp->setKey('JBSWY3DPEHPK3PXP', 'plain');
        $totp->setKey('JBSWY3DPEHPK3PXP', 'tuned');
        $totp->setWindow(3, 'tuned');
        $totp->setStep(300, 'tuned');
        $totp->setLength(8, 'tuned');
        $totp->setAlgorithm('sha256', 'tuned');

        $tunedReference = new Totp(window: 3, step: 300, length: 8, algorithm: 'sha256');
        $tunedReference->setKey('JBSWY3DPEHPK3PXP', 'reference');
        $plainReference = new Totp();
        $plainReference->setKey('JBSWY3DPEHPK3PXP', 'reference');

        $now = 1800000000;

        $this->assertSame(
            $tunedReference->generate('param1', $now, 'reference'),
            $totp->generate('param1', $now, 'tuned')
        );
        $this->assertSame(
            $plainReference->generate('param1', $now, 'reference'),
            $totp->generate('param1', $now, 'plain')
        );

        // 'tuned': three past steps of five minutes.
        $tunedCode = $totp->generate(null, $now, 'tuned');
        $this->assertTrue($totp->validate($tunedCode, null, $now + 900, 'tuned'));
        $this->assertFalse($totp->validate($tunedCode, null, $now + 1200, 'tuned'));

        // 'plain': one past step of thirty seconds.
        $plainCode = $totp->generate(null, $now, 'plain');
        $this->assertTrue($totp->validate($plainCode, null, $now + 30, 'plain'));
        $this->assertFalse($totp->validate($plainCode, null, $now + 60, 'plain'));
    }

    public function testASettingOfAKeyIsRefusedLikeACommonOne()
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Hash algorithm "md5" gives 16 bytes, a code needs 20.');

        $this->totp->setAlgorithm('md5', 'captcha');
    }

    public function testTheCommonKeyIsUsedWhenNoIdentifierIsGiven()
    {
        // The same key as the common one and under an identifier, with the
        // common settings: the two codes have to be the same.
        $totp = new Totp();
        $totp->setKey('JBSWY3DPEHPK3PXP');
        $totp->setKey('JBSWY3DPEHPK3PXP', 'named');
        $now = 1800000000;

        $code = $totp->generate(null, $now);

        $this->assertSame($totp->generate(null, $now, 'named'), $code);
        $this->assertSame($totp->generate('param1', $now, 'named'), $totp->generate('param1', $now));
        $this->assertTrue($totp->validate($code, null, $now));
        $this->assertTrue($totp->validate($code, null, $now + 30));
        $this->assertFalse($totp->validate($code, null, $now + 60));
    }

    public function testAnIdentifierWithoutAKeyNeverBorrowsTheCommonOne()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP');
        $refusals = [];

        try {
            $this->totp->generate(keyIdentifier: 'unknown');
        } catch (\InvalidArgumentException $exception) {
            $refusals[] = $exception->getMessage();
        }
        try {
            $this->totp->validate('123456', keyIdentifier: 'unknown');
        } catch (\InvalidArgumentException $exception) {
            $refusals[] = $exception->getMessage();
        }

        $this->assertSame(
            [
                'Key not found for identifier \'unknown\'',
                'Key not found for identifier \'unknown\'',
            ],
            $refusals
        );
    }

    public function testNoIdentifierWithoutACommonKeyIsRefused()
    {
        $this->totp->setKey('JBSWY3DPEHPK3PXP', 'named');
        $refusals = [];

        try {
            $this->totp->generate();
        } catch (\InvalidArgumentException $exception) {
            $refusals[] = $exception->getMessage();
        }
        try {
            $this->totp->validate('123456');
        } catch (\InvalidArgumentException $exception) {
            $refusals[] = $exception->getMessage();
        }
        try {
            $this->totp->setKey('');
        } catch (\InvalidArgumentException $exception) {
            $refusals[] = $exception->getMessage();
        }
        try {
            $this->totp->setKey('!!!!');
        } catch (\InvalidArgumentException $exception) {
            $refusals[] = $exception->getMessage();
        }

        $this->assertSame(
            [
                'Common key not found',
                'Common key not found',
                'Common key cannot be empty',
                'Common key is not a valid Base32 string',
            ],
            $refusals
        );
    }

    public function testSettersChain()
    {
        $totp = new Totp();
        $chained = $totp
            ->setKey('JBSWY3DPEHPK3PXP', 'captcha')
            ->setWindow(30, 'captcha')
            ->setStep(60, 'captcha')
            ->setLength(8, 'captcha')
            ->setAlgorithm('sha256', 'captcha');

        $this->assertSame($totp, $chained);
        $this->assertSame(30, $totp->getWindow('captcha'));
        $this->assertSame(60, $totp->getStep('captcha'));
        $this->assertSame(8, $totp->getLength('captcha'));
        $this->assertSame('sha256', $totp->getAlgorithm('captcha'));
        $this->assertSame(8, strlen($totp->generate(keyIdentifier: 'captcha')));
    }

    public function testAnArgumentOrderOfTheFormerSignatureIsRefused()
    {
        // setWindow('captcha', 30) was the order of the first draft: the
        // identifier is not an int, it has to fail where it is written.
        $this->expectException(\TypeError::class);

        $this->totp->setWindow('captcha', 30);
    }

    public function testAFiveMinuteCodeIsAMatterOfStepNotOfWindow()
    {
        // Five minutes of validity, three live codes — where a window of ten
        // over a thirty-second step would keep twelve.
        $totp = new Totp(window: 1, step: 300);
        $totp->setKey('JBSWY3DPEHPK3PXP', 'reset');

        $now = 1800000000;
        $code = $totp->generate(null, $now, 'reset');

        $this->assertTrue($totp->validate($code, null, $now - 300, 'reset'));
        $this->assertTrue($totp->validate($code, null, $now + 300, 'reset'));
        $this->assertFalse($totp->validate($code, null, $now + 900, 'reset'));
    }

    /**
     * Encode an ASCII string to Base32, for the RFC fixtures only.
     */
    private static function toBase32(string $ascii): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $encoded = '';
        $bits = 0;
        $value = 0;

        for ($i = 0; $i < strlen($ascii); $i++) {
            $value = ($value << 8) | ord($ascii[$i]);
            $bits += 8;

            while ($bits >= 5) {
                $encoded .= $alphabet[($value >> ($bits - 5)) & 31];
                $bits -= 5;
            }
        }

        if ($bits > 0) {
            $encoded .= $alphabet[($value << (5 - $bits)) & 31];
        }

        return $encoded;
    }
}
