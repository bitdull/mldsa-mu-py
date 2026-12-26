# Installation

mldsa-mu requires Python 3.10 or later. The library uses SHAKE256 from
Python's standard library and has no runtime dependencies or optional extras.

| Package manager | Command |
| --- | --- |
| pip | `pip install mldsa-mu` |
| UV | `uv add mldsa-mu` |

Import its three public functions from `mldsa_mu`:

```python
from mldsa_mu import generate, public_key_from_pkix, public_key_from_pkix_b64
```

The library includes type information for static type checking. It does not
require an ASN.1 parser, an ML-DSA implementation, a cloud SDK or access to
a private key.

If your application already depends on `cryptography` 51.0 or later, that
library also provides `MLDSAMuHasher`. Consider using it instead. mldsa-mu
is useful when computing μ is all you need and you want to avoid a compiled
cryptography dependency.

See [Quickstart](quickstart.md) to compute your first external μ.
