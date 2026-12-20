# Keys

## The common key and named keys

```php
$totp = (new Totp())
    ->setKey('JBSWY3DPEHPK3PXP')            // common key
    ->setKey('GEZDGNBVGY3TQOJQ', 'login')   // key of 'login'
    ->setWindow(10, 'login');               // window of 'login' only

$totp->generate();                          // code of the common key
$totp->generate(keyIdentifier: 'login');    // code of the key of 'login'
$totp->validate($code, keyIdentifier: 'login');
$totp->generate(keyIdentifier: 'unknown');  // throws: 'unknown' has no key
```

One `Totp` holds several keys, each under a key identifier: the login, the password reset, the captcha of an
application, each with its own secret and, if needed, its own settings. The common key is the key used when no
identifier is given. It is not a fallback: an identifier no key was set under throws, it never borrows the common
key. With no identifier and no common key set, `generate` and `validate` throw too.

| Method | |
|---|---|
| `setKey(string $key, ?string $keyIdentifier = null): static` | the key of an identifier, or the common key; returns the `Totp` |

## Base32

A key is Base32 (RFC 4648), as an authenticator app displays it and as a user types it: spaces, lower case and the
`=` padding are accepted and dropped. The key is checked when it is set: an empty key, or one that holds a character
outside the alphabet, throws there — never later, when a code is computed.

```php
$totp->setKey('jbsw y3dp ehpk 3pxp');   // the same key as 'JBSWY3DPEHPK3PXP'
$totp->setKey('JBSWY3DP1');             // throws: '1' is not Base32
```

## A new key

```php
$key = $totp->generateKey();   // 32 characters of Base32: 160 random bits
```

`generateKey` draws 160 bits from `random_bytes` and writes them in Base32, without padding. The key is returned, not
set: it is stored by the caller (the user's record, the configuration), then given to `setKey`.

## Derived keys

With a derivation parameter, the code is computed with HMAC(key, parameter) instead of the key: a code generated for
one parameter validates with no other. One key then serves many uses — one code per user, per form, per challenge —
without a secret per use to store.

```php
$code = $totp->generate('user-42');

$totp->validate($code, 'user-42'); // true
$totp->validate($code, 'user-43'); // false
```

The HMAC uses the algorithm of the key identifier. A derivation parameter goes with a named key the same way:
`generate('user-42', keyIdentifier: 'reset')`.
