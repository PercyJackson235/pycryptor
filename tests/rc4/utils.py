try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
    from cryptography.hazmat.primitives.ciphers import Cipher
    baseline_implemenation = True
except ImportError:
    ARC4 = None
    Cipher = None
    baseline_implemenation = False
import pytest
from itertools import cycle, islice
from string import printable


@pytest.fixture
def key():
    return b"a" * 16


@pytest.fixture
def baseline_arc4_encryptor(key):
    cipher_instance = Cipher(ARC4(key), mode=None)
    return cipher_instance.encryptor()


@pytest.fixture
def baseline_arc4_decryptor(key):
    cipher_instance = Cipher(ARC4(key), mode=None)
    return cipher_instance.decryptor()


data_params = [
    b"a",
    pytest.param("a", marks=pytest.mark.xfail),
    b"fake" * 16,
    pytest.param("fake" * 16, marks=pytest.mark.xfail),
    bytes(islice(cycle(printable.encode()), 100)),
    pytest.param("".join(islice(cycle(printable), 100)), marks=pytest.mark.xfail),
]

