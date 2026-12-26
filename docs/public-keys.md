# Public keys

Every external μ is bound to a particular ML-DSA public key. The library
accepts raw public keys in `generate` and provides two helpers for extracting
them from SubjectPublicKeyInfo (SPKI), the PKIX public-key structure.

## Supported parameter sets

| Parameter set | Raw key (bytes) | DER SPKI (bytes) | Base64 SPKI (characters) |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1312 | 1334 | 1780 |
| ML-DSA-65 | 1952 | 1974 | 2632 |
| ML-DSA-87 | 2592 | 2614 | 3488 |

## Raw public key

If your key provider exports the raw ML-DSA public key, use it directly:

```python
from pathlib import Path
from mldsa_mu import generate

public_key = Path("public-key.raw").read_bytes()
mu = generate(public_key, b"hello world")
```

The function checks the raw key's length. It does not certify the key's
origin, authenticity or correspondence to a private key.

## DER-encoded SubjectPublicKeyInfo

DER is a binary encoding. Many cryptographic providers return public keys
as a DER SPKI rather than as the raw algorithm-specific bytes.

```python
from pathlib import Path
from mldsa_mu import generate, public_key_from_pkix

spki_der = Path("public-key.der").read_bytes()
public_key = public_key_from_pkix(spki_der)
mu = generate(public_key, b"hello world")
```

The parser requires a canonical DER SPKI with the appropriate ML-DSA
algorithm identifier, absent parameters, zero unused bits in the BIT STRING
and the exact key length. Other key types, non-canonical encodings and
trailing data are rejected.

## Base64-encoded SubjectPublicKeyInfo

Some APIs return the DER SPKI as Base64 text:

```python
from pathlib import Path
from mldsa_mu import public_key_from_pkix_b64

spki_b64 = Path("public-key.b64").read_text(encoding="ascii")
public_key = public_key_from_pkix_b64(spki_b64)
```

The helper accepts `str` or `bytes`. Supply one unwrapped line of standard
Base64 with the required padding. Whitespace, newlines, PEM markers and the
URL-safe alphabet are not accepted.

## PEM public key

A PEM public key encodes DER as wrapped Base64 with header and footer lines.
Read the PEM contents as a string, for example with
`Path("public-key.pem").read_text(encoding="ascii")`, then remove the wrapping
explicitly before calling the Base64 helper.

```{testsetup} pem
from base64 import b64encode

# Construct a synthetic SPKI only for the executable documentation test.
raw = bytes(1312)
der = bytes.fromhex("30820532 300b 0609608648016503040311 03820521 00") + raw
encoded = b64encode(der).decode("ascii")
pem = (
    "-----BEGIN PUBLIC KEY-----\n"
    + "\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
    + "\n-----END PUBLIC KEY-----"
)
```

```{testcode} pem
from mldsa_mu import public_key_from_pkix_b64

lines = pem.strip().splitlines()
if not lines or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
    raise ValueError("Expected a PEM public key")

public_key = public_key_from_pkix_b64("".join(lines[1:-1]))
```

```{testcleanup} pem
assert public_key == raw
```

These helpers extract public keys, not X.509 certificates, private keys,
or arbitrary ASN.1 structures. They check the input length before parsing or
decoding to avoid processing oversized input.
