"""Sphinx configuration for the mldsa-mu documentation."""

from importlib.metadata import version as package_version

project = "mldsa-mu"
author = "Neil Smith"
release = package_version("mldsa-mu")

extensions = [
    "myst_parser",
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.viewcode",
    "sphinx.ext.doctest",
]

root_doc = "index"
exclude_patterns = ["_build"]
html_theme = "furo"
html_logo = "https://docs.bitdull.org/logo.svg"
html_favicon = html_logo
html_css_files = ["https://docs.bitdull.org/main.css"]
html_baseurl = "https://docs.bitdull.org/mldsa-mu-py/"
html_title = f"{project} {release}"
autodoc_member_order = "bysource"
autodoc_typehints = "signature"
