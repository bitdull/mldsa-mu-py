# API reference

The public API consists of just three functions, all imported from
`mldsa_mu`. See [the usage guide](../index.md)
for examples with each key format.

## Generate external μ

```{eval-rst}
.. autofunction:: mldsa_mu.generate
```

Returns exactly 64 bytes. The message is hashed without constructing a copy;
compatible byte buffers such as `bytearray` and `memoryview` are also accepted
at runtime. An unsupported raw key length or a context longer than 255 bytes
raises `ValueError`; a non-bytes context raises `TypeError`.

## Extract a raw key from binary DER

```{eval-rst}
.. autofunction:: mldsa_mu.public_key_from_pkix
```

Use when your input is the DER bytes of a PKIX SubjectPublicKeyInfo (SPKI).
It returns the raw key bytes for `generate`.

## Extract a raw key from Base64 text

```{eval-rst}
.. autofunction:: mldsa_mu.public_key_from_pkix_b64
```

Use when the DER SPKI is Base64-encoded. It returns the same raw key bytes
as `public_key_from_pkix`, without a separate Base64 decoding step.

Both parsers require canonical ML-DSA SPKI, including the correct algorithm
identifier, absent parameters and exact key size. They reject oversized
inputs before decoding or parsing. Malformed supported input formats raise
`ValueError` (including Base64 decoding errors); neither parser accepts a
certificate or a private key.

| Parameter set | Raw key (bytes) | DER SPKI (bytes) | Base64 SPKI (characters) |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1312 | 1334 | 1780 |
| ML-DSA-65 | 1952 | 1974 | 2632 |
| ML-DSA-87 | 2592 | 2614 | 3488 |
