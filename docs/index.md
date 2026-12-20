# Documentation — blackcube/totp

Time-based one-time passwords of RFC 6238: a code of six to ten digits computed from a secret key and the time, that
changes every step and that the server validates without storing it. The Node.js port, `@blackcube/totp`, gives the
same codes: a code generated here validates there, and the other way round.

## What this package gives you

```
  PHP, with this package                        Node.js (@blackcube/totp)
  $totp->setKey($key, 'login')                  totp.setKey(key, 'login')
  $totp->generate(keyIdentifier: 'login')       totp.generate(null, null, 'login')
  $totp->validate($token, 'user-42')            totp.validate(token, 'user-42')
  new Totp(step: 300)                           new Totp({ step: 300 })
```

## Contents

| File | Topic |
|---|---|
| [installation.md](installation.md) | Install, the class, a Yii container definition, the tests |
| [codes.md](codes.md) | Generating and validating a code, the window, the step, the length, the algorithm |
| [keys.md](keys.md) | The common key, named keys, derived keys, a new key, Base32 |

## When to use what

| You want to… | Use |
|---|---|
| A code for an authenticator app | `new Totp()`, `setKey($key)`, `validate($token)` |
| A new secret for a user | `generateKey()` |
| Several secrets in one object (login, reset, captcha) | `setKey($key, $keyIdentifier)`, then `keyIdentifier:` on each call |
| One secret, one code per user, form or challenge | a derivation parameter: `generate($parameter)`, `validate($token, $parameter)` |
| A code that lasts minutes, not seconds | `step` and `window`: see [codes.md](codes.md) |
| A code of a given moment | the `timestamp` argument, in seconds |

## Conventions

- **The value first, the key identifier last.** Every method takes the key identifier as its last argument; without
  one, it works on the common value. A setter returns the `Totp`: the calls chain.
- **The common key is not a fallback.** An identifier no key was set under throws, it never borrows the common key.
- **Settings are common unless a key identifier has its own.** The arguments of the constructor are the common
  settings; `setWindow(10, 'login')` changes the window of `'login'` and nothing else.
- **A mistake throws where it is made.** A setting out of range, a key that is empty or not Base32, an unknown
  algorithm throw an `InvalidArgumentException` in the setter, not when a code is computed.
- **Timestamps in seconds**, as `time()` gives them.
- **Same codes as the Node.js port.** Both are tested against the vectors of RFC 6238: see
  [installation.md](installation.md).
