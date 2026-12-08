import assume_breach_agent


def test_version_is_exposed() -> None:
    assert assume_breach_agent.__version__ == "0.1.0"
