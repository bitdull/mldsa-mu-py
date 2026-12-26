# Limitations

mldsa-mu has a deliberately narrow scope: computing external μ for pure
ML-DSA and extracting the raw ML-DSA public key from supported encodings.

## What the library does not do

- Generate key pairs, store secret keys, sign messages or verify signatures.
- Implement HashML-DSA or support other signature algorithms.
- Establish trust in a public key, validate certificates or check that a key
  belongs to the expected signer.
- Supply a streaming hashing interface or handle message canonicalisation,
  transport, authentication or authorisation for your application.

## Input requirements and errors

| Function | Supported inputs | Errors |
| --- | --- | --- |
| `generate` | Raw key bytes of a supported length, message bytes, optional context bytes (0–255 bytes) | `ValueError` for unsupported key or context length; `TypeError` for non-bytes context or incompatible hashing inputs. |
| `public_key_from_pkix` | Canonical ML-DSA SPKI as `bytes` | `TypeError` for non-bytes input; `ValueError` for invalid or unsupported encoding. |
| `public_key_from_pkix_b64` | Standard unwrapped Base64 SPKI as `str` or `bytes` | `ValueError` (including Base64 decoding errors) for malformed or unsupported encodings; unsupported input types are outside the API. |

Although `generate` is annotated with `message: bytes`, the implementation
also accepts compatible byte buffers such as `bytearray` and `memoryview`.
Avoid mutating such a buffer during hashing. The context must be `bytes`
because its length is encoded into the ML-DSA message representation.

A raw key is checked for a supported byte length; the library cannot infer
whether arbitrary bytes of that length came from a genuine key. Obtain the
key from a trusted source and use the same corresponding key for signing
and verification.

## Resource usage and validation

Both SPKI parsers reject unsupported lengths before parsing the content.
They process only the fixed-size encodings listed in
[Public keys](public-keys.md). The hashing implementation absorbs the message
in place, without constructing a full copy, but cannot prevent callers
from allocating large inputs before invoking it.

The project's tests compare μ against frozen NIST ACVP vectors and,
where available, an independent ML-DSA implementation in `cryptography`.
The tests also check malformed encodings, resource bounds and the public
package's typing marker. See the
[test documentation](https://github.com/bitdull/mldsa-mu-py/tree/main/tests)
for details. These checks do not constitute a formal security certification
or a FIPS validation of the package.
