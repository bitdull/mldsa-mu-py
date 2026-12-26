# API reference

Import the public interface from `mldsa_mu`. The following reference is
generated from the three exported functions and their docstrings. Other
modules and constants are implementation details.

## Compute external μ

```{eval-rst}
.. autofunction:: mldsa_mu.generate
```

See [External μ](../external-mu.md) for the calculation, context and
message-encoding requirements.

## Extract a raw public key

```{eval-rst}
.. autofunction:: mldsa_mu.public_key_from_pkix
```

```{eval-rst}
.. autofunction:: mldsa_mu.public_key_from_pkix_b64
```

See [Public keys](../public-keys.md) for supported encodings and
[Limitations](../limitations.md) for errors and trust boundaries.
