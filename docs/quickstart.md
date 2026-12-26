# Quickstart

Install the library:

```shell
pip install mldsa-mu
```

## Compute external μ

Obtain the public key corresponding to the private signing key. If you have a
DER-encoded SubjectPublicKeyInfo file, extract the raw public key and compute
μ over the exact bytes to be signed:

```python
from pathlib import Path
from mldsa_mu import generate, public_key_from_pkix

# Read the public key exported by your signer.
public_key = public_key_from_pkix(Path("public-key.der").read_bytes())

# Compute the 64-byte representative of the message.
message = b"hello world"
mu = generate(public_key, message)
print(mu.hex())
```

If you already have the raw public key, pass it directly to `generate`.
For Base64, PEM and the supported key sizes, see [Public keys](public-keys.md).

## Try it without a signer

This self-contained example demonstrates the calculation and optional
domain-separation context using a synthetic, correctly sized byte string.
It is a test input, not a public key obtained from a real signing key.

```{testcode} quickstart
from mldsa_mu import generate

public_key = bytes(1312)
message = b"hello world"
mu = generate(public_key, message)

print(len(mu))
print(mu == generate(public_key, message))
print(mu != generate(public_key, message, context=b"my-protocol-v1"))
```

```{testoutput} quickstart
64
True
True
```

## Send μ to the signer

Pass the 64 raw bytes of μ to the signer's external-μ operation, selecting
the same ML-DSA key used to compute it. Do not treat μ as a signature, or
send its hexadecimal representation unless the service explicitly requires
that encoding.

For verification with ordinary pure ML-DSA, use the original message,
the corresponding public key and the same context. Alternatively, a verifier
that accepts external μ can compute it independently from those trusted inputs.

See [AWS KMS](aws-kms.md) for a signing and verification example.
