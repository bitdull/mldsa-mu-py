# mldsa-mu

Compute external μ (mu) for pure ML-DSA ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)).

External μ is a 64-byte representation of a message, bound to the public key
and an optional context. Compute it locally and send it to a compatible signer
such as a KMS or HSM, without sending the original message or needing the
private key.

## Installation

Python 3.10 or later. No runtime dependencies.

```shell
pip install mldsa-mu
```

## Which function should I use?

`generate` always takes the **raw ML-DSA public key**. The other two functions
extract that raw key from an encoded public key, when necessary.

| What you have | What to use |
| --- | --- |
| Raw ML-DSA public key bytes | Pass directly to `generate`. |
| DER-encoded PKIX public key (binary SPKI) | `public_key_from_pkix`, then `generate`. |
| Base64-encoded DER PKIX public key (text or bytes) | `public_key_from_pkix_b64`, then `generate`. |

PKIX public keys are commonly provided as a SubjectPublicKeyInfo (SPKI)
structure. It wraps the raw public key with information identifying its
algorithm. DER is the binary encoding of that structure; Base64 is a text
encoding of those DER bytes.

```{testsetup} *
from base64 import b64encode

# Synthetic key material used only for the executable documentation tests.
raw_public_key = bytes(1312)
spki_der = bytes.fromhex("30820532 300b 0609608648016503040311 03820521 00") + raw_public_key
spki_b64 = b64encode(spki_der).decode("ascii")
```

### Raw public key

If your provider gives you the raw key bytes, no parsing is needed:

```{testcode} raw
from mldsa_mu import generate

# raw_public_key is the raw key obtained from your signer.
mu = generate(raw_public_key, b"hello world")
```

```{testcleanup} raw
assert len(mu) == 64
```

A raw ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key is 1312, 1952 or 2592 bytes
respectively.

### DER-encoded public key

Use `public_key_from_pkix` if the key is binary DER in PKIX/SPKI format,
for example from a DER file or a cryptography provider's SDK.

```{testcode} der
from mldsa_mu import generate, public_key_from_pkix

# spki_der is the DER-encoded public key, as bytes.
public_key = public_key_from_pkix(spki_der)
mu = generate(public_key, b"hello world")
```

```{testcleanup} der
assert public_key == raw_public_key
assert mu == generate(raw_public_key, b"hello world")
```

### Base64-encoded public key

Use `public_key_from_pkix_b64` if the same DER/SPKI structure has been
Base64-encoded, for example for transport in JSON.

```{testcode} base64
from mldsa_mu import generate, public_key_from_pkix_b64

# spki_b64 is the Base64 of the DER public key, as str or bytes.
public_key = public_key_from_pkix_b64(spki_b64)
mu = generate(public_key, b"hello world")
```

```{testcleanup} base64
assert public_key == raw_public_key
assert mu == generate(raw_public_key, b"hello world")
assert public_key_from_pkix_b64(spki_b64.encode("ascii")) == raw_public_key
```

This helper decodes Base64 and extracts the raw key in one call. It expects
standard, unwrapped Base64 with any required padding. If your provider has
Base64-encoded **the raw key itself**, rather than a DER SPKI, decode it with
`base64.b64decode(raw_b64, validate=True)` and pass the result directly to `generate`.

A PEM public key is normally a DER SPKI expressed as wrapped Base64. Remove
the `-----BEGIN PUBLIC KEY-----` and `-----END PUBLIC KEY-----` lines and
join the Base64 body into one line before passing it to
`public_key_from_pkix_b64`. Neither helper accepts a PEM file directly.

## Context

Pass a context only if your signing protocol uses one. It must be bytes and
at most 255 bytes long. The default is empty (`b""`).

```{testcode} context
from mldsa_mu import generate

mu = generate(raw_public_key, b"hello world", context=b"my-protocol-v1")
```

```{testcleanup} context
assert len(mu) == 64
assert mu != generate(raw_public_key, b"hello world")
```

The same message, raw public key and context must be used for verification.

## Using μ with AWS KMS

The Python boto3 `get_public_key` response contains the DER-encoded public key
as bytes, so use `public_key_from_pkix`. The AWS CLI returns the same
`PublicKey` field as Base64 text, so use `public_key_from_pkix_b64` instead.

Send the resulting 64 raw bytes of μ to the KMS signing operation using
`MessageType="EXTERNAL_MU"`. See
[Using ML-DSA External μ with AWS KMS](https://nsmith.net/aws-kms-mldsa-external-mu)
for a complete example.

## Scope

This library computes external μ for pure ML-DSA, not HashML-DSA. It does not
sign or verify messages. Obtain the public key from a trusted source and
use its corresponding private signing key. The parsers validate the encoding,
not the key's authenticity; `generate` checks the raw key length.

If you already use `cryptography` 51.0 or later, it also provides
`MLDSAMuHasher`. This library is useful when you need only μ and want no
additional runtime dependencies.

```{toctree}
:maxdepth: 1
:caption: Reference

reference/index
GitHub <https://github.com/bitdull/mldsa-mu-py>
```
