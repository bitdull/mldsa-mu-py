# mldsa-mu

**Compute external μ (mu) for ML-DSA (FIPS 204) in Python.**

When a key management service (KMS) or hardware security module (HSM)
supports external μ, the application can compute a 64-byte message
representative locally and send it to the signer instead of sending the
original message. The private key stays with the signer.

mldsa-mu is a small, pure Python library with no runtime dependencies.
It supports all three ML-DSA parameter sets and extracts raw keys from
canonical DER or standard Base64-encoded SubjectPublicKeyInfo (SPKI).

Start with [Installation](installation.md) and the [Quickstart](quickstart.md).
The guides explain key formats, how external μ is constructed, how to use it
with AWS KMS and the scope of the library.

```{toctree}
:maxdepth: 2
:caption: Getting started

installation
quickstart
```

```{toctree}
:maxdepth: 2
:caption: Using the library

external-mu
public-keys
aws-kms
limitations
```

```{toctree}
:maxdepth: 2
:caption: API reference

reference/index
```

```{toctree}
:maxdepth: 1
:caption: About the project

GitHub README <https://github.com/bitdull/mldsa-mu-py#readme>
```
