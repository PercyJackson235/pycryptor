from .utils import baseline_implemenation
import pytest


@pytest.fixture(autouse=not baseline_implemenation, scope="module")
def fail_module():
    pytest.fail(
        "Missing cryptography ARC4 implementation. Can not verify algorithm accuracy!"
    )
