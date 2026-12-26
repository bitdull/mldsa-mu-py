# External μ

ML-DSA is the Module-Lattice-Based Digital Signature Algorithm standardised
in [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204). Its pure variant
constructs a public-key-bound message representative as part of signing.

External μ allows a caller to perform this calculation before contacting a
signer. Only a 64-byte representative needs to be transmitted, regardless of
the original message size. The signer must explicitly support this interface.

## Calculation

For pure ML-DSA, FIPS 204 defines the following construction (Algorithms 2
and 7):

```text
tr = SHAKE256(public_key, 64)
M' = 0x00 || len(context) || context || message
μ  = SHAKE256(tr || M', 64)
```

- `public_key` is the raw ML-DSA public key, not its DER or PEM representation.
- `len(context)` is a single byte encoding the length of the context.
- The first byte, `0x00`, is the domain separator for pure ML-DSA.
- `||` denotes concatenation and both SHAKE256 outputs are 64 bytes.

The implementation absorbs the message into the SHAKE256 state without
constructing a concatenated copy of it. The message must nevertheless be
available in memory or as a compatible buffer; there is no streaming API.

## Context

Use a context when your application needs domain separation between signing
protocols. By default, the context is empty. It must be a byte string of at
most 255 bytes, with an identical value used during verification.

```{testcode} context
from mldsa_mu import generate

# Synthetic input for demonstration only.
public_key = bytes(1952)
message = b"invoice: 123"

without_context = generate(public_key, message)
with_context = generate(public_key, message, context=b"invoices-v1")

print(without_context != with_context)
```

```{testoutput} context
True
```

## External μ is not HashML-DSA

Computing μ outside the signer does not change the signature scheme into
HashML-DSA (the pre-hash variant of ML-DSA). HashML-DSA uses a different
message encoding and domain separator. This library implements only the
pure ML-DSA construction.

Do not substitute a generic SHAKE256 digest of the message, or pass an
already hashed message unless those digest bytes are themselves the message
your signing protocol defines. μ depends on the public key, message and
context, including their exact encodings.
