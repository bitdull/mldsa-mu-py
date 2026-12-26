[![Tests](https://github.com/bitdull/mldsa-mu-py/actions/workflows/publish.yml/badge.svg?branch=main)](https://github.com/bitdull/mldsa-mu-py/actions/workflows/publish.yml)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/mldsa-mu?period=total&units=INTERNATIONAL_SYSTEM&left_color=GRAY&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/mldsa-mu)

# mldsa-mu

A tiny, **zero-dependency** Python library for computing **external μ (mu)**
as specified by ML-DSA ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)).

**[Documentation](https://docs.bitdull.org/mldsa-mu-py/)** ·
[PyPI](https://pypi.org/project/mldsa-mu/)

With external μ, the client hashes the message and sends only a 64-byte μ
to a compatible signer, such as a KMS or HSM. The client needs neither
the private key nor a full ML-DSA implementation.

## Design

- **No runtime dependencies:** μ is computed using the standard library's
  SHAKE256; public-key parsing needs no ASN.1 library.
- **Pure Python:** supports Python 3.10 or later, including PyPy, without
  platform-specific wheels or compiled extensions.
- **Small enough to read:** the implementation is deliberately narrow and
  easy to review.
- **Strict key formats:** supports ML-DSA-44, ML-DSA-65 and ML-DSA-87, checks
  raw key lengths and extracts keys from canonical DER SPKI.
- **Independent checks:** tests use NIST ACVP vectors and, where available,
  interoperability checks against `cryptography`. The test dependencies
  are not required at runtime.

If your application already depends on `cryptography` 51.0 or later, it
also provides `MLDSAMuHasher`. Use mldsa-mu when computing μ is all you need
and avoiding additional dependencies matters.

## Usage

```shell
pip install mldsa-mu
```

```python
from pathlib import Path
from mldsa_mu import generate, public_key_from_pkix

public_key = public_key_from_pkix(Path("public-key.der").read_bytes())
mu = generate(public_key, b"hello world")
```

Send the resulting 64 bytes to a signer that supports external μ. The library
does not perform signing or verification.

The [documentation](https://docs.bitdull.org/mldsa-mu-py/) covers the calculation,
public-key formats (including Base64 and PEM), context, limitations,
AWS KMS integration and the public Python API. For an AWS KMS walkthrough,
see [Using ML-DSA External μ with AWS KMS](https://nsmith.net/aws-kms-mldsa-external-mu).

## Development

Use [Hatch](https://hatch.pypa.io/) to manage the development environment.

```shell
pip install hatch
hatch run dev:pytest
hatch run dev:fmt
hatch run dev:typing
```

Build distributions using UV:

```shell
uv build --no-sources
```

The publishing workflow builds the distributions once, runs lint and type
checks, and tests the built wheel on all supported Python versions. Push a
tag matching the version in `src/mldsa_mu/__about__.py` without a `v`
prefix to publish via PyPI Trusted Publishing in the `pypi` environment.

## Documentation development

The documentation is maintained in Markdown in `docs/`. Sphinx, MyST and
Furo generate the website, and the API reference comes from the public
functions and their docstrings. The documentation environment uses Python
3.13 without raising the library's Python 3.10 minimum.

Build the HTML:

```shell
hatch run docs:sphinx-build -a -W -b html -d docs/_build/doctrees/html docs docs/_build/html
```

Open `docs/_build/html/index.html`, or use the live-reloading server:

```shell
hatch run docs:sphinx-autobuild -a docs docs/_build/html
```

After renaming or removing pages, clean the generated output:

```shell
hatch run docs:sphinx-build -M clean docs docs/_build
```

Test the executable examples:

```shell
hatch run docs:sphinx-build -W -b doctest -d docs/_build/doctrees/doctest docs docs/_build/doctest
```

The Documentation workflow builds and tests the site on the docs branch and
pull requests to main, and deploys to GitHub Pages on main. Configure Pages
to use GitHub Actions; the Bitdull organisation site provides the custom
domain, so no project-specific domain is needed.

No generated HTML should be committed. Keep the documentation in sync with
the public API and supported behaviour.

## Licence

MIT. See [LICENSE](LICENSE).
