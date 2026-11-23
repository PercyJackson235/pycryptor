from cryptography.hazmat.primitives.ciphers.algorithms import AES, AES128, AES256
from cryptography.hazmat.primitives.ciphers import Cipher, modes, CipherContext
import pytest
from enum import IntEnum
from itertools import cycle, islice


BLOCK_SIZE: int = (AES.block_size // 8)
BIT_BLOCK_SIZE: int = AES.block_size


class KeyBitSize(IntEnum):
    SMALL_KEY = 128
    MEDIUM_KEY = 192
    LARGE_KEY = 256
    ANY_KEY = 0


# key_params = [
#     (b"a" * 16, KeyBitSize.SMALL_KEY),
#     (b"a" * 24, KeyBitSize.MEDIUM_KEY),
#     (b"a" * 32, KeyBitSize.LARGE_KEY),
#     (b"a" * 16, KeyBitSize.ANY_KEY),
#     (b"a" * 24, KeyBitSize.ANY_KEY),
#     (b"a" * 32, KeyBitSize.ANY_KEY),
# ]


key_params = [
    b"a" * 16,
    b"a" * 24,
    b"a" * 32,
]


data_params = [
    b"a",
    pytest.param("b", marks=pytest.mark.xfail),
    b"fake" * 16,
    pytest.param("baba" * 16, marks=pytest.mark.xfail),
    bytes(islice(cycle(b"fake"), 100)),
    pytest.param("".join(islice(cycle("ba"), 100)), marks=pytest.mark.xfail),
    b"happy birthday" * 500
]


def create_baseline_aes_encryptor(key: bytes, Algorithm: type[AES | AES128 | AES256], mode: modes.Mode) -> CipherContext:
    return Cipher(Algorithm(key), mode).encryptor()


def create_baseline_aes_decryptor(key: bytes, Algorithm: type[AES | AES128 | AES256], mode: modes.Mode) -> CipherContext:
    return Cipher(Algorithm(key), mode).decryptor()


# @pytest.fixture
# def long_data() -> bytes:
#     return b"happy birthday" * 500


# @pytest.fixture
# def static_iv() -> bytes:
#     return b"b" * BLOCK_SIZE

