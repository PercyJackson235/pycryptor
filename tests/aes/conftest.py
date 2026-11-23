import importlib

import pytest

try:
    _ = importlib.import_module("cryptography.hazmat.primitives.ciphers.algorithm")
    baseline_implemenation = True
except ImportError:
    baseline_implemenation = False


@pytest.fixture(autouse=not baseline_implemenation, scope="module")
def fail_module():
    pytest.fail(
        "Missing cryptography AES implementation. Can not verify algorithm accuracy!"
    )
