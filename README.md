# mldsa-mu

![Tests](https://github.com/bitdull/mldsa-mu-py/actions/workflows/publish.yml/badge.svg?branch=main)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/mldsa-mu?period=total&units=INTERNATIONAL_SYSTEM&left_color=GRAY&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/mldsa-mu)

A tiny, **zero-dependency** Python library for computing **external μ (mu)** values as specified by **ML-DSA (FIPS 204)**.

With external μ, the client hashes the message and sends only a 64-byte μ to the signer, such as a KMS or HSM. The client never needs the private key or a full ML-DSA implementation. It only needs SHAKE256, which Python's standard library already has. That's all this library uses.

If you're using this library with **AWS KMS**, see [Using ML-DSA External μ with AWS KMS](https://nsmith.net/aws-kms-mldsa-external-mu) for a worked example.

---

## Why mldsa-mu?

- **No dependencies.** μ is computed with `hashlib`, and public keys are parsed without an ASN.1 library. `pip install mldsa-mu` adds this package and nothing else. That keeps deployment packages small, such as Lambda functions and container images, and leaves no third-party code to audit or patch.
- **Pure Python, runs anywhere.** There are no compiled extensions or platform-specific wheels, and it doesn't depend on which OpenSSL your environment was built with. It works on CPython 3.10+ and PyPy.
- **Small enough to read.** The whole implementation is a single file of about 90 lines, including the comments that explain each security decision. You can review all of it before you trust it with your signing pipeline.
- **Strict about keys.** `public_key_from_pkix` accepts only ML-DSA-44, ML-DSA-65 and ML-DSA-87 public keys in their canonical DER encoding, and `generate` accepts only raw public keys of those sizes. An RSA key, an encoded key passed where the raw key belongs, or a malformed encoding raises `ValueError`, instead of silently giving a μ that never verifies.
- **Tested against independent implementations.** μ is checked against vectors from NIST's ACVP test suite, and against [`cryptography`](https://cryptography.io/): a signature made over this library's μ must verify against the original message and context.

### When to use `cryptography` instead

[`cryptography`](https://cryptography.io/) 51.0 and later can also compute μ, with `MLDSAMuHasher`. If your project already depends on a recent `cryptography`, that's a good choice and you don't need this library. Use `mldsa-mu` when computing μ is all you need, and a compiled cryptography toolkit would be a large dependency to add for one hash.

---

## What is μ?

In ML-DSA, the value **μ** is defined as:

```
μ = SHAKE256(tr || M', 64)
```

where:

- `tr = SHAKE256(public_key, 64)`
- `M' = 0x00 || len(context) || context || message`

This library implements exactly that construction, for "pure" ML-DSA (not the pre-hash variant, HashML-DSA). An optional context of up to 255 bytes is supported for domain separation.

---

## Installation

```bash
pip install mldsa-mu
```

---

## Usage

### Example: generate μ from a raw public key
```python
from mldsa_mu import generate

# The raw public key: 1312 (ML-DSA-44), 1952 (ML-DSA-65) or 2592 (ML-DSA-87) bytes.
# To get it from a DER or Base64 key file, see the examples below.
public_key = bytes.fromhex("...")
message = b"hello world"

mu = generate(public_key, message)
print(mu)
```

### Example: generate μ with a domain-separation context
```python
from mldsa_mu import generate

public_key = bytes.fromhex("...")  # raw ML-DSA public key
message = b"important message"
context = b"my-protocol-v1"

mu = generate(public_key, message, context=context)
print(mu)
```

### Example: extract raw public key from DER-encoded PKIX (SPKI) and generate μ
```python
from mldsa_mu import generate, public_key_from_pkix

with open("public_key.spki.der", "rb") as f:
    spki_der = f.read()

public_key = public_key_from_pkix(spki_der)

mu = generate(public_key, b"hello world")
print(mu)
```

### Example: extract raw public key from base64-encoded PKIX (SPKI)
```python
from mldsa_mu import generate, public_key_from_pkix_b64

spki_b64 = (
    "MIIFMjALBglghkgBZQMEAxEDggUhA..."  # ML-DSA-44 SPKI
)

public_key = public_key_from_pkix_b64(spki_b64)

mu = generate(public_key, b"hello world")
print(mu)
```

Only standard, unwrapped Base64 is accepted: a single line using the `A–Z a–z 0–9 + /` alphabet with `=` padding. Line breaks, surrounding whitespace, PEM headers and URL-safe Base64 raise `ValueError`. To read a PEM file, remove the header and footer lines and join the rest:

```python
with open("public_key.pem") as f:
    spki_b64 = "".join(
        line.strip() for line in f if line.strip() and not line.startswith("-----")
    )
```

### Input types and limits

- `public_key_from_pkix` accepts `bytes`. Wrap a `bytearray` or `memoryview` in `bytes()` first.
- `public_key_from_pkix_b64` accepts `str` or `bytes`.
- `generate` takes the raw public key, a `message` of any bytes-like type, and a `context` of type `bytes`, at most 255 bytes long.

Both parsers check the input length before doing any other work. A valid ML-DSA key file is exactly 1334, 1974 or 2614 bytes (1780, 2632 or 3488 Base64 characters), and anything else is rejected immediately, so parsing never allocates more than a few kilobytes, however large the input. `generate` hashes the message in place, without copying it.

---

## Development

Create (and remove if needed) the Hatch dev environment.
```bash
hatch env remove dev
hatch env create dev
```

Run tests: `hatch run dev:pytest`

Format and lint code: `hatch run dev:fmt`

Run code type checking: `hatch run dev:typing`

## License

`mldsa-mu` is distributed under the terms of the [MIT](https://spdx.org/licenses/MIT.html) license.
