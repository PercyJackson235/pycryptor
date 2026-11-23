try:
    from cryptography.hazmat.primitives.ciphers import algorithms as _
    baseline_implemenation = True
except ImportError:
    baseline_implemenation = False
import pytest

@pytest.fixture(autouse=not baseline_implemenation, scope="module")
def fail_module():
    pytest.fail("Missing cryptography AES implementation. Can not verify algorithm accuracy!")
