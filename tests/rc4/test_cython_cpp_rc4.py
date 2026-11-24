try:
    from pycryptor.cppcrypt import rc4 as rc4_module
except ImportError:
    rc4_module = None
from .utils import key, baseline_arc4_encryptor, baseline_arc4_decryptor, data_params
import pytest


pytestmark = [
    pytest.mark.RC4,
    pytest.mark.CythonCpp,
    pytest.mark.skipif(
        rc4_module is None, reason="Cython C++ Extension Module for rc4 is unavailable!"
    ),
]


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_cython_cpp_rc4_function_encryption(
    key: bytes, baseline_arc4_encryptor, data: str | bytes
):
    expected_result = (
        baseline_arc4_encryptor.update(
            data if isinstance(data, bytes) else data.encode()
        )
        + baseline_arc4_encryptor.finalize()
    )
    result = rc4_module.rc4(key, data)
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_cython_cpp_rc4_function_decryption(
    key: bytes, baseline_arc4_encryptor, baseline_arc4_decryptor, data: str | bytes
):
    ciphertext = (
        baseline_arc4_encryptor.update(
            data if isinstance(data, bytes) else data.encode()
        )
        + baseline_arc4_encryptor.finalize()
    )
    expected_result = (
        baseline_arc4_decryptor.update(ciphertext) + baseline_arc4_decryptor.finalize()
    )
    if isinstance(data, str):
        result = rc4_module.rc4(key, ciphertext.decode())
    else:
        result = rc4_module.rc4(key, ciphertext)
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_cython_cpp_rc4_stream_iterator_encryption(key, baseline_arc4_encryptor, data):
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_data = data if isinstance(data, bytes) else data.encode()
    expected_result = (
        b"".join(
            baseline_arc4_encryptor.update(baseline_data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_arc4_encryptor.finalize()
    )
    result = b"".join(rc4_module.rc4_stream(key, data, chunk_size))
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_cython_cpp_rc4_stream_iterator_decryption(
    key, baseline_arc4_encryptor, baseline_arc4_decryptor, data
):
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_data = data if isinstance(data, bytes) else data.encode()
    ciphertext = (
        b"".join(
            baseline_arc4_encryptor.update(baseline_data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_arc4_encryptor.finalize()
    )
    expected_result = (
        baseline_arc4_decryptor.update(ciphertext) + baseline_arc4_decryptor.finalize()
    )
    if isinstance(data, str):
        result = rc4_module.rc4(key, ciphertext.decode())
    else:
        result = rc4_module.rc4(key, ciphertext)
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.encryption
def test_cython_cpp_rc4_class_encryption(key, baseline_arc4_encryptor, data):
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_data = data if isinstance(data, bytes) else data.encode()
    expected_result = (
        b"".join(
            baseline_arc4_encryptor.update(baseline_data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_arc4_encryptor.finalize()
    )
    encryptor = rc4_module.RC4(key)
    result = b"".join(encryptor.update(data[offset:offset+chunk_size]) for offset in range(0, msg_len, chunk_size))
    assert result == expected_result


@pytest.mark.parametrize("data", data_params)
@pytest.mark.decryption
def test_cython_cpp_rc4_class_decryption(
    key, baseline_arc4_encryptor, baseline_arc4_decryptor, data
):
    msg_len = len(data)
    chunk_size = 4 if msg_len <= 64 else 64
    baseline_data = data if isinstance(data, bytes) else data.encode()
    ciphertext = (
        b"".join(
            baseline_arc4_encryptor.update(baseline_data[offset : offset + chunk_size])
            for offset in range(0, msg_len, chunk_size)
        )
        + baseline_arc4_encryptor.finalize()
    )
    expected_result = (
        baseline_arc4_decryptor.update(ciphertext) + baseline_arc4_decryptor.finalize()
    )
    encryptor = rc4_module.RC4(key)
    if isinstance(data, str):
        test_ciphertext = ciphertext.decode()
    else:
        test_ciphertext = ciphertext
    result = b"".join(encryptor.update(test_ciphertext[offset:offset+chunk_size]) for offset in range(0, msg_len, chunk_size))
    assert result == expected_result
