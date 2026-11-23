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
import pytest
from cryptography.exceptions import AlreadyFinalized
from cryptography.hazmat.primitives.ciphers import algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from ..utils import (
    BIT_BLOCK_SIZE,
    BLOCK_SIZE,
    create_baseline_aes_decryptor,
    create_baseline_aes_encryptor,
    data_params,
    key_params,
)

pytestmark = [
    pytest.mark.AES,
    pytest.mark.Python,
    pytest.mark.ECB,
    pytest.mark.skipif(
        missing_testing_version, reason="Python Module for aes is unavailable!"
    ),
    pytest.mark.skipif(
        not hasattr(test_modes, "ECB"), reason="Python ECB Mode is unavailable!"
    ),
]


FinalizedErrors = PyAlreadyFinalized, AlreadyFinalized
InvalidIVErrors = PyInvalidIVSize, TypeError


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_python_aes_128_class_ECB_encryption(data: bytes):
    key = b"a" * 16
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES128, modes.ECB()
    )
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    testing_encryptor = cipher.Cipher(
        aes_module.AES128(key), test_modes.ECB()
    ).encryptor()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_python_aes_128_class_ECB_decryption(data: bytes):
    key = b"a" * 16
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES128, modes.ECB()
    )
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(
        key, algorithms.AES128, modes.ECB()
    )
    testing_decryptor = cipher.Cipher(
        aes_module.AES128(key), test_modes.ECB()
    ).decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = (
        unpadder.update(
            baseline_decryptor.update(expected_encrytion_result)
            + baseline_decryptor.finalize()
        )
        + unpadder.finalize()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_python_aes_192_class_ECB_encryption(data: bytes):
    key = b"a" * 24
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(key, algorithms.AES, modes.ECB())
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    testing_encryptor = cipher.Cipher(
        aes_module.AES192(key), test_modes.ECB()
    ).encryptor()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_python_aes_192_class_ECB_decryption(data: bytes):
    key = b"a" * 24
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(key, algorithms.AES, modes.ECB())
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(key, algorithms.AES, modes.ECB())
    testing_decryptor = cipher.Cipher(
        aes_module.AES192(key), test_modes.ECB()
    ).decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = (
        unpadder.update(
            baseline_decryptor.update(expected_encrytion_result)
            + baseline_decryptor.finalize()
        )
        + unpadder.finalize()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_python_aes_256_class_ECB_encryption(data: bytes):
    key = b"a" * 32
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES256, modes.ECB()
    )
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    testing_encryptor = cipher.Cipher(
        aes_module.AES256(key), test_modes.ECB()
    ).encryptor()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_python_aes_256_class_ECB_decryption(data: bytes):
    key = b"a" * 32
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(
        key, algorithms.AES256, modes.ECB()
    )
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(
        key, algorithms.AES256, modes.ECB()
    )
    testing_decryptor = cipher.Cipher(
        aes_module.AES256(key), test_modes.ECB()
    ).decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = (
        unpadder.update(
            baseline_decryptor.update(expected_encrytion_result)
            + baseline_decryptor.finalize()
        )
        + unpadder.finalize()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("key", key_params)
@pytest.mark.encryption
def test_python_aes_class_ECB_encryption(key: bytes, data: bytes):
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(key, algorithms.AES, modes.ECB())
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    testing_encryptor = cipher.Cipher(aes_module.AES(key), test_modes.ECB()).encryptor()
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


@pytest.mark.parametrize("data", data_params)
@pytest.mark.parametrize("key", key_params)
@pytest.mark.decryption
def test_python_aes_class_ECB_decryption(key: bytes, data: bytes):
    Padding = PKCS7(BIT_BLOCK_SIZE)
    padder = Padding.padder()
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_encryptor = create_baseline_aes_encryptor(key, algorithms.AES, modes.ECB())
    padded_data = padder.update(data) + padder.finalize()
    expected_encrytion_result = (
        baseline_encryptor.update(padded_data) + baseline_encryptor.finalize()
    )
    baseline_decryptor = create_baseline_aes_decryptor(key, algorithms.AES, modes.ECB())
    testing_decryptor = cipher.Cipher(aes_module.AES(key), test_modes.ECB()).decryptor()
    unpadder = Padding.unpadder()
    expected_decryption_result = (
        unpadder.update(
            baseline_decryptor.update(expected_encrytion_result)
            + baseline_decryptor.finalize()
        )
        + unpadder.finalize()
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
