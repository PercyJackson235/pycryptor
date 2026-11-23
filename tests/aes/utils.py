from itertools import cycle, islice

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, CipherContext, modes
from cryptography.hazmat.primitives.ciphers.algorithms import AES, AES128, AES256

BLOCK_SIZE: int = AES.block_size // 8
BIT_BLOCK_SIZE: int = AES.block_size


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
    b"happy birthday" * 500,
]


def create_baseline_aes_encryptor(
    key: bytes, Algorithm: type[AES | AES128 | AES256], mode: modes.Mode
) -> CipherContext:
    return Cipher(Algorithm(key), mode).encryptor()


def create_baseline_aes_decryptor(
    key: bytes, Algorithm: type[AES | AES128 | AES256], mode: modes.Mode
) -> CipherContext:
    return Cipher(Algorithm(key), mode).decryptor()
