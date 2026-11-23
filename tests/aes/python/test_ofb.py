try:
    from pycryptor.pycrypt import aes as aes_module
    from pycryptor.pycrypt import cipher
    from pycryptor.pycrypt import modes as test_modes
    from pycryptor.pycrypt.cryptor_errors import AlreadyFinalized as PyAlreadyFinalized
    from pycryptor.pycrypt.cryptor_errors import InvalidIVSize as PyInvalidIVSize

    missing_testing_version = False
except ImportError:
    missing_testing_version = True
    test_modes = cipher = PyAlreadyFinalized = PyInvalidIVSize = None
import os

import pytest
from cryptography.exceptions import AlreadyFinalized
from cryptography.hazmat.decrepit.ciphers import modes
from cryptography.hazmat.primitives.ciphers import algorithms

from ..utils import (
    BLOCK_SIZE,
    create_baseline_aes_decryptor,
    create_baseline_aes_encryptor,
    data_params,
    key_params,
)

pytestmark = [
    pytest.mark.AES,
    pytest.mark.Python,
    pytest.mark.OFB,
    pytest.mark.skipif(
        missing_testing_version, reason="Python Module for aes is unavailable!"
    ),
    pytest.mark.skipif(
        not hasattr(test_modes, "OFB"), reason="Python OFB Mode is unavailable!"
    ),
]


FinalizedErrors = PyAlreadyFinalized, AlreadyFinalized
InvalidIVErrors = PyInvalidIVSize, TypeError


iv_params = [
    bytes(range(BLOCK_SIZE)),
    pytest.param(
        bytes(range(BLOCK_SIZE + 5)),
        marks=pytest.mark.xfail(raises=InvalidIVErrors),
    ),
    pytest.param(
        bytes(range(BLOCK_SIZE)).decode(),
        marks=pytest.mark.xfail(raises=InvalidIVErrors),
    ),
    os.urandom(BLOCK_SIZE),
]


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_python_aes_128_class_OFB_encryption(data: bytes, iv: bytes):
    key = b"a" * 16
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_encryptor = cipher.Cipher(
        aes_module.AES128(key), test_modes.OFB(iv)
    ).encryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES128, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    encryption_result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert len(encryption_result) == len(expected_encrytion_result)
    assert encryption_result == expected_encrytion_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_python_aes_128_class_OFB_decryption(data: bytes, iv: bytes):
    key = b"a" * 16
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_decryptor = cipher.Cipher(
        aes_module.AES128(key), test_modes.OFB(iv)
    ).decryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES128, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(
        key, algorithms.AES128, modes.OFB(iv)
    )
    expected_decryption_result = (
        baseline_decryptor.update(expected_encrytion_result)
        + baseline_decryptor.finalize()
    )
    decryption_result = (
        b"".join(
            testing_decryptor.update(
                expected_encrytion_result[offset : offset + chunk_size]
            )
            for offset in range(0, len(expected_encrytion_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_python_aes_192_class_OFB_encryption(data: bytes, iv: bytes):
    key = b"a" * 24
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_encryptor = cipher.Cipher(
        aes_module.AES192(key), test_modes.OFB(iv)
    ).encryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    encryption_result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert len(encryption_result) == len(expected_encrytion_result)
    assert encryption_result == expected_encrytion_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_python_aes_192_class_OFB_decryption(data: bytes, iv: bytes):
    key = b"a" * 24
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_decryptor = cipher.Cipher(
        aes_module.AES192(key), test_modes.OFB(iv)
    ).decryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(
        key, algorithms.AES, modes.OFB(iv)
    )
    expected_decryption_result = (
        baseline_decryptor.update(expected_encrytion_result)
        + baseline_decryptor.finalize()
    )
    decryption_result = (
        b"".join(
            testing_decryptor.update(
                expected_encrytion_result[offset : offset + chunk_size]
            )
            for offset in range(0, len(expected_encrytion_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_python_aes_256_class_OFB_encryption(data: bytes, iv: bytes):
    key = b"a" * 32
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_encryptor = cipher.Cipher(
        aes_module.AES256(key), test_modes.OFB(iv)
    ).encryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES256, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    encryption_result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert len(encryption_result) == len(expected_encrytion_result)
    assert encryption_result == expected_encrytion_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_python_aes_256_class_OFB_decryption(data: bytes, iv: bytes):
    key = b"a" * 32
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_decryptor = cipher.Cipher(
        aes_module.AES256(key), test_modes.OFB(iv)
    ).decryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES256, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(
        key, algorithms.AES256, modes.OFB(iv)
    )
    expected_decryption_result = (
        baseline_decryptor.update(expected_encrytion_result)
        + baseline_decryptor.finalize()
    )
    decryption_result = (
        b"".join(
            testing_decryptor.update(
                expected_encrytion_result[offset : offset + chunk_size]
            )
            for offset in range(0, len(expected_encrytion_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("key", key_params)
@pytest.mark.encryption
def test_python_aes_class_OFB_encryption(key: bytes, data: bytes, iv: bytes):
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_encryptor = cipher.Cipher(
        aes_module.AES(key), test_modes.OFB(iv)
    ).encryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    encryption_result = (
        b"".join(
            testing_encryptor.update(data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + testing_encryptor.finalize()
    )
    assert len(encryption_result) == len(expected_encrytion_result)
    assert encryption_result == expected_encrytion_result
    with pytest.raises(FinalizedErrors):
        testing_encryptor.update(b"encrypt" * BLOCK_SIZE)


@pytest.mark.parametrize("iv", iv_params)
@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("key", key_params)
@pytest.mark.decryption
def test_python_aes_class_OFB_decryption(key: bytes, data: bytes, iv: bytes):
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    testing_decryptor = cipher.Cipher(
        aes_module.AES(key), test_modes.OFB(iv)
    ).decryptor()
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES, modes.OFB(iv)
    )
    expected_encrytion_result = (
        baseline_encryptor.update(data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(
        key, algorithms.AES, modes.OFB(iv)
    )
    expected_decryption_result = (
        baseline_decryptor.update(expected_encrytion_result)
        + baseline_decryptor.finalize()
    )
    decryption_result = (
        b"".join(
            testing_decryptor.update(
                expected_encrytion_result[offset : offset + chunk_size]
            )
            for offset in range(0, len(expected_encrytion_result), chunk_size)
        )
        + testing_decryptor.finalize()
    )
    assert decryption_result == expected_decryption_result
    with pytest.raises(FinalizedErrors):
        testing_decryptor.update(b"decrypt" * BLOCK_SIZE)
