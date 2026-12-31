# blackcube/totp

Time-based one-time passwords of RFC 6238, with named keys and key derivation. One class, no framework and no
dependency: the codes are those of an authenticator app, and the same key, settings and timestamp give the same code
in the Node.js port, `@blackcube/totp`.

Documentation: [docs/](docs/index.md) for developers, [llm-doc/](llm-doc/index.md) for LLMs — both shipped in the
package.

## Installation

```bash
composer require blackcube/totp
```

## Usage

```php
use Blackcube\Totp\Totp;

$totp = (new Totp())
    ->setKey('JBSWY3DPEHPK3PXP')               // common key
    ->setKey('GEZDGNBVGY3TQOJQ', 'login');     // key of 'login'

$code = $totp->generate();                     // six digits, valid for this step
$totp->validate($code);                        // true
$totp->generate(keyIdentifier: 'login');       // the code of the key of 'login'
$totp->generate('user-42');                    // a code derived for 'user-42', valid for no other parameter
```

| Topic | | |
|---|---|---|
| Codes | `generate`, `validate`; the settings `window`, `step`, `length`, `algorithm` | [docs/codes.md](docs/codes.md) |
| Keys | `setKey`, the common key, named keys, derived keys, `generateKey` | [docs/keys.md](docs/keys.md) |

## Related packages

| Package | |
|---|---|
| [`@blackcube/totp`](https://www.npmjs.com/package/@blackcube/totp) ([GitHub](https://github.com/blackcubeio/nodejs-totp)) | the Node.js port |
| [`blackcube-totp`](https://crates.io/crates/blackcube-totp) ([GitHub](https://github.com/blackcubeio/rust-totp)) | the Rust port |

## Tests

`./vendor/bin/codecept run`: the vectors of RFC 6238 and the rules of the class, no mock. See
[docs/installation.md](docs/installation.md).

## License

BSD-3-Clause, see [LICENSE.md](LICENSE.md).
