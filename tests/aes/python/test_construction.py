try:
    from pycryptor.pycrypt import aes as aes_module
    from pycryptor.pycrypt.cryptor_errors import CryptoKeyError

    missing_testing_version = False
except ImportError:
    missing_testing_version = True
import pytest

from ..utils import key_params

pytestmark = [
    pytest.mark.AES,
    pytest.mark.Python,
    pytest.mark.CheckValidKeys,
    pytest.mark.skipif(
        missing_testing_version, reason="Python Module for aes is unavailable!"
    ),
]


@pytest.mark.parametrize(
    "key",
    [
        b"a" * 16,
        pytest.param(
            b"a" * 24,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        ),
        pytest.param(
            b"a" * 32,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        ),
    ],
)
def test_python_aes_128_class_construction(key: bytes):
    aes_module.AES128(key)
    assert len(key) in aes_module.AES128.keys_sizes


@pytest.mark.parametrize(
    "key",
    [
        pytest.param(
            b"a" * 16,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        ),
        b"a" * 24,
        pytest.param(
            b"a" * 32,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        ),
    ],
)
def test_python_aes_192_class_construction(key: bytes):
    aes_module.AES192(key)
    assert len(key) in aes_module.AES192.keys_sizes


@pytest.mark.parametrize(
    "key",
    [
        pytest.param(
            b"a" * 16,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        ),
        pytest.param(
            b"a" * 24,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        ),
        b"a" * 32,
    ],
)
def test_python_aes_256_class_construction(key: bytes):
    aes_module.AES256(key)
    assert len(key) in aes_module.AES256.keys_sizes


@pytest.mark.parametrize(
    "key",
    key_params
    + [
        pytest.param(
            b"a" * 48,
            marks=pytest.mark.xfail(reason="Invalid Key Length", raises=CryptoKeyError),
        )
    ],
)
def test_python_aes_class_construction(key: bytes):
    aes_module.AES(key)
    assert len(key) in aes_module.AES.keys_sizes
