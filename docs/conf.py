"""Sphinx configuration for the mldsa-mu documentation."""

import xml.etree.ElementTree as ET
from importlib.metadata import version as package_version
from pathlib import Path
from urllib.parse import quote, urljoin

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


def _write_sitemap(app, exception):
    """Write a sitemap containing the published documentation pages."""
    if exception is not None or app.builder.name != "html":
        return

    root = ET.Element("urlset", xmlns="http://www.sitemaps.org/schemas/sitemap/0.9")
    for docname in sorted(app.env.found_docs):
        uri = app.builder.get_target_uri(docname)
        url = ET.SubElement(root, "url")
        ET.SubElement(url, "loc").text = urljoin(app.config.html_baseurl, quote(uri, safe="/%"))

    ET.indent(root)
    ET.ElementTree(root).write(
        Path(app.outdir) / "sitemap.xml", encoding="utf-8", xml_declaration=True
    )


def setup(app):
    app.connect("build-finished", _write_sitemap)
