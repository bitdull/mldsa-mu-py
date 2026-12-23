from importlib.resources import files


def test_package_is_typed() -> None:
    assert files("mldsa_mu").joinpath("py.typed").is_file()
